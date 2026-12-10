// SPDX-License-Identifier: GPL-2.0
/*
 * Out-of-tree Linux Ring-0 C shim for `airlock.ko` (`vmm-core-host`).
 *
 * Bridges Linux kernel C macros, VFS/miscdevice/anon_inode registration,
 * memory pinning, W^X `.cwasm` PTE permissions, kthreads, waitqueues, and
 * KVM-independent per-slice SVM guest entry to `libairlock_rust.a`.
 */

#define pr_fmt(fmt) "airlock: " fmt

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cpu.h>
#include <linux/cpufeature.h>
#include <linux/cpuhotplug.h>
#include <linux/cpumask.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/eventfd.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iommu.h>
#include <linux/iversion.h>
#include <linux/jiffies.h>
#include <linux/kcov.h>
#include <linux/kmsan-checks.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/pci.h>
#include <linux/percpu.h>
#include <linux/poll.h>
#include <linux/preempt.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/stat.h>
#include <linux/version.h>
#include <linux/sched/task.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/syscore_ops.h>
#include <linux/uaccess.h>
#include <linux/user-return-notifier.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include <asm/asm.h>
#include <asm/cpu.h>
#include <asm/cpuid/api.h>
#include <asm/debugreg.h>
#include <asm/desc.h>
#include <asm/fpu/api.h>
#include <asm/ibt.h>
#include <asm/msr.h>
#include <asm/msr-index.h>
#include <asm/nospec-branch.h>
#include <asm/pgtable.h>
#include <asm/processor.h>
#include <asm/processor-flags.h>
#include <asm/segment.h>
#include <asm/set_memory.h>
#include <asm/spec-ctrl.h>
#include <asm/special_insns.h>
#include <asm/svm.h>
#include <asm/tlbflush.h>
#include <asm/tsc.h>
#include <asm/virt.h>

#include "airlock_kapi.h"

extern int airlock_svm_vmrun(u64 *gprs, u64 vmcb_pa, u64 host_vmsave_pa, int do_host_vmsave);
extern int airlock_vmx_vmenter(u64 *gprs, int launched, u64 *cached_host_rsp);
extern void airlock_vmx_vmexit_entry(void);
static u64 airlock_wasm_sleep_begin(void);
static void airlock_wasm_sleep_end(u64 saved);

/* =========================================================================
 * Logging & Heap Allocation (`#[global_allocator]`)
 * ========================================================================= */

void airlock_kapi_log_info(const char *msg, size_t len)
{
    /* `msg` may live in an uninstrumented Rust stack buffer (`StackBuf`). */
    if (msg && len)
        kmsan_unpoison_memory(msg, len);
    pr_info("%.*s\n", (int)len, msg);
}

void airlock_kapi_log_err(const char *msg, size_t len)
{
    if (msg && len)
        kmsan_unpoison_memory(msg, len);
    pr_err("%.*s\n", (int)len, msg);
}

void *airlock_kapi_alloc(size_t size, size_t align, bool zeroed)
{
    size_t req = size ? size : 1;
    gfp_t gfp = (in_atomic() ? GFP_ATOMIC : GFP_KERNEL) | (zeroed ? __GFP_ZERO : 0);
    void *ptr;

    if (align > ARCH_KMALLOC_MINALIGN) {
        if (align > PAGE_SIZE)
            return NULL;
        req = ALIGN(req, align);
    }
    ptr = in_atomic() ? kmalloc(req, gfp) : kvmalloc(req, gfp);
    /* Rust `#[global_allocator]` initializes heap allocations without KMSAN instrumentation. */
    if (ptr && !zeroed)
        kmsan_unpoison_memory(ptr, req);
    return ptr;
}

void airlock_kapi_free(void *ptr)
{
    if (ptr)
        kvfree(ptr);
}

/* =========================================================================
 * CPU / SMP / Task / Time & Per-CPU Virtualization Save Areas
 * ========================================================================= */

#define AIRLOCK_TLB_OWNER_SLOTS 64

struct airlock_tlb_owners {
    u64 owner[AIRLOCK_TLB_OWNER_SLOTS];
};

static DEFINE_PER_CPU(struct page *, airlock_host_vmsave_page);
static DEFINE_PER_CPU(u64, airlock_host_vmsave_pa);
static DEFINE_PER_CPU(struct airlock_tlb_owners, airlock_svm_asid_owners);
static DEFINE_PER_CPU(struct airlock_tlb_owners, airlock_vmx_vpid_owners);
static DEFINE_PER_CPU(call_single_data_t, airlock_kick_csd);
static DEFINE_PER_CPU(raw_spinlock_t, airlock_kick_csd_lock);
static DEFINE_PER_CPU(bool, airlock_bp_spec_reduce_set);
struct airlock_host_vmsave_cache {
    struct task_struct *task;
    unsigned long csw;
};
static DEFINE_PER_CPU(struct airlock_host_vmsave_cache, airlock_host_vmsave_cache);
static bool airlock_rebooting;
static u64 airlock_guest_xsave_mask = 0x1ULL;

#define AIRLOCK_XFEATURE_MASK_PKRU (1ULL << 9)

#ifndef MSR_ZEN4_BP_CFG
#ifdef MSR_AMD64_BP_CFG
#define MSR_ZEN4_BP_CFG MSR_AMD64_BP_CFG
#else
#define MSR_ZEN4_BP_CFG 0xc001102e
#endif
#endif

#ifndef MSR_ZEN4_BP_CFG_BP_SPEC_REDUCE_BIT
#ifdef MSR_AMD64_BP_CFG_BP_SPEC_REDUCE_BIT
#define MSR_ZEN4_BP_CFG_BP_SPEC_REDUCE_BIT MSR_AMD64_BP_CFG_BP_SPEC_REDUCE_BIT
#else
#define MSR_ZEN4_BP_CFG_BP_SPEC_REDUCE_BIT 4
#endif
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
#define AIRLOCK_SYSCORE_ARGS void *data
#define AIRLOCK_SYSCORE_UNUSED() ((void)data)
#else
#define AIRLOCK_SYSCORE_ARGS void
#define AIRLOCK_SYSCORE_UNUSED() ((void)0)
#endif

static u64 airlock_vmx_basic_msr;
static u64 airlock_vmx_ept_vpid_cap;
static u64 airlock_vmx_cr0_fixed0;
static u64 airlock_vmx_cr0_fixed1 = ~0ULL;
static u64 airlock_vmx_cr4_fixed0;
static u64 airlock_vmx_cr4_fixed1 = ~0ULL;
static bool airlock_vmx_caps_valid;

struct airlock_vmx_vmcs_slot {
    u64 vmcs_pa;
    void *vmcs_va;
    struct list_head cpu_list;
    int cpu;
    int host_state_cpu;
    u64 cached_host_cr3;
    u64 cached_host_cr4;
    u64 cached_host_fs_base;
    u64 cached_host_rsp;
    u32 written_proc_ctls;
    u32 written_activity_state;
    u32 written_guest_intr_status;
    bool initialized;
    bool launched;
    bool entry_intr_may_be_valid;
};

struct airlock_vmx_exit_stats {
    u64 extint;
    u64 nmi;
    u64 cpuid;
    u64 hlt;
    u64 cr;
    u64 io;
    u64 rdmsr;
    u64 wrmsr;
    u64 ept;
    u64 apicv;
    u64 other;
};

static DEFINE_PER_CPU(struct airlock_vmx_exit_stats, airlock_vmx_exits);

#ifdef X86_VIRT_ARBITER_API
static DEFINE_PER_CPU(bool, airlock_virt_cpu_ref);
static DEFINE_PER_CPU(struct list_head, airlock_loaded_vmcss);
static DEFINE_PER_CPU(u64, airlock_current_vmcs_pa);
static DEFINE_PER_CPU(atomic_t, airlock_vcpu_home_count);
static DEFINE_MUTEX(airlock_virt_lock);
static unsigned int airlock_virt_active_vms;
static unsigned int airlock_virt_active_vms_fast;
static bool airlock_virt_claim_enabled;
static int airlock_virt_feat;
static int airlock_virt_cpuhp_state = -1;

static void airlock_release_virt_cpu(void);
static void airlock_virt_release_this_cpu(void *unused);
static void airlock_emergency_disable_virt_cpu(void);

static const struct x86_virt_owner_ops airlock_virt_owner = {
    .name = "airlock",
    .release_virt_cpu = airlock_release_virt_cpu,
    .handles_ibpb = false,
};

#ifdef CONFIG_USER_RETURN_NOTIFIER
enum airlock_uret_idx {
    AIRLOCK_URET_TSC_AUX = 0,
    AIRLOCK_URET_STAR,
    AIRLOCK_URET_LSTAR,
    AIRLOCK_URET_CSTAR,
    AIRLOCK_URET_SYSCALL_MASK,
    AIRLOCK_URET_NR,
};

static const u32 airlock_uret_msrs[AIRLOCK_URET_NR] = {
    [AIRLOCK_URET_TSC_AUX]      = MSR_TSC_AUX,
    [AIRLOCK_URET_STAR]         = MSR_STAR,
    [AIRLOCK_URET_LSTAR]        = MSR_LSTAR,
    [AIRLOCK_URET_CSTAR]        = MSR_CSTAR,
    [AIRLOCK_URET_SYSCALL_MASK] = MSR_SYSCALL_MASK,
};

struct airlock_uret_slot {
    u64 host_val;
    u64 curr_val;
    bool host_valid;
};

struct airlock_uret_cpu {
    struct user_return_notifier urn;
    struct airlock_uret_slot slots[AIRLOCK_URET_NR];
    u8 dirty_mask;
    bool registered;
};

static DEFINE_PER_CPU(struct airlock_uret_cpu, airlock_uret_state);

static void airlock_on_user_return(struct user_return_notifier *urn)
{
    struct airlock_uret_cpu *st =
        container_of(urn, struct airlock_uret_cpu, urn);
    unsigned long flags;
    u8 dirty;
    int i;

    local_irq_save(flags);
    if (st->registered) {
        st->registered = false;
        user_return_notifier_unregister(&st->urn);
    }
    dirty = st->dirty_mask;
    st->dirty_mask = 0;
    for (i = 0; i < AIRLOCK_URET_NR; i++) {
        if ((dirty & (u8)(1U << i)) && st->slots[i].host_valid &&
            st->slots[i].curr_val != st->slots[i].host_val) {
            wrmsrq_safe(airlock_uret_msrs[i], st->slots[i].host_val);
            st->slots[i].curr_val = st->slots[i].host_val;
        }
    }
    local_irq_restore(flags);
}

static inline void airlock_uret_set_guest_irqoff(enum airlock_uret_idx idx, u64 guest_val)
{
    struct airlock_uret_cpu *st = this_cpu_ptr(&airlock_uret_state);
    struct airlock_uret_slot *slot = &st->slots[idx];
    unsigned long flags;

    local_irq_save(flags);
    if (!slot->host_valid) {
        rdmsrq(airlock_uret_msrs[idx], slot->host_val);
        slot->curr_val = slot->host_val;
        slot->host_valid = true;
    }
    if (slot->curr_val != guest_val) {
        wrmsrq(airlock_uret_msrs[idx], guest_val);
        slot->curr_val = guest_val;
    }
    if (slot->curr_val != slot->host_val)
        st->dirty_mask |= (u8)(1U << idx);
    else
        st->dirty_mask &= (u8)~(1U << idx);

    if (st->dirty_mask && !st->registered) {
        st->urn.on_user_return = airlock_on_user_return;
        user_return_notifier_register(&st->urn);
        st->registered = true;
    } else if (!st->dirty_mask && st->registered) {
        st->registered = false;
        user_return_notifier_unregister(&st->urn);
    }
    local_irq_restore(flags);
}

static inline void airlock_tsc_aux_set_guest_irqoff(u64 guest_tsc_aux)
{
    airlock_uret_set_guest_irqoff(AIRLOCK_URET_TSC_AUX, guest_tsc_aux);
}

static void airlock_uret_drop_this_cpu(void)
{
    struct airlock_uret_cpu *st = this_cpu_ptr(&airlock_uret_state);
    unsigned long flags;
    u8 dirty;
    int i;

    local_irq_save(flags);
    if (st->registered) {
        st->registered = false;
        user_return_notifier_unregister(&st->urn);
    }
    dirty = st->dirty_mask;
    st->dirty_mask = 0;
    for (i = 0; i < AIRLOCK_URET_NR; i++) {
        if ((dirty & (u8)(1U << i)) && st->slots[i].host_valid &&
            st->slots[i].curr_val != st->slots[i].host_val)
            wrmsrq_safe(airlock_uret_msrs[i], st->slots[i].host_val);
        st->slots[i].host_valid = false;
        st->slots[i].curr_val = 0;
    }
    local_irq_restore(flags);
}

static void airlock_uret_drop_ipi(void *unused)
{
    (void)unused;
    airlock_uret_drop_this_cpu();
}
#endif /* CONFIG_USER_RETURN_NOTIFIER */

struct airlock_vmx_hoist_cpu {
    bool active;
    bool dt_dirty;
    u64 host_kgs;
    u64 *guest_kgs_ptr;
};

static DEFINE_PER_CPU(struct airlock_vmx_hoist_cpu, airlock_vmx_hoist_state);

static void airlock_vmx_hoist_flush_this_cpu(void)
{
    struct airlock_vmx_hoist_cpu *h = this_cpu_ptr(&airlock_vmx_hoist_state);
    unsigned long flags;

    if (likely(!READ_ONCE(h->active)))
        return;

    local_irq_save(flags);
    if (h->active) {
        if (h->guest_kgs_ptr)
            rdmsrq(MSR_KERNEL_GS_BASE, *h->guest_kgs_ptr);
        wrmsrq(MSR_KERNEL_GS_BASE, h->host_kgs);
        if (h->dt_dirty) {
            invalidate_tss_limit();
            load_fixmap_gdt(raw_smp_processor_id());
        }
        h->active = false;
        h->dt_dirty = false;
        h->guest_kgs_ptr = NULL;
    }
    local_irq_restore(flags);
}
#else /* !X86_VIRT_ARBITER_API */
static inline void airlock_vmx_hoist_flush_this_cpu(void)
{
}
static DEFINE_PER_CPU(struct page *, airlock_hsave_page);
static DEFINE_PER_CPU(struct page *, airlock_vmxon_page);
static DEFINE_PER_CPU(u64, airlock_hsave_pa);
static DEFINE_PER_CPU(u64, airlock_vmxon_pa);
static DEFINE_PER_CPU(bool, airlock_svm_owned);
static DEFINE_MUTEX(airlock_svm_lock);
static unsigned int airlock_svm_active_vms;
static unsigned int airlock_svm_active_vms_fast;
static bool airlock_svm_kvm_present = IS_BUILTIN(CONFIG_KVM_AMD);
static bool airlock_svm_claim_enabled;
static int airlock_svm_cpuhp_state = -1;
static atomic_t airlock_fallback_vpid = ATOMIC_INIT(0);
#endif /* X86_VIRT_ARBITER_API */

static DEFINE_PER_CPU(u64, airlock_fpu_lazy_hits);
static DEFINE_PER_CPU(u64, airlock_fpu_lazy_misses);
static DEFINE_PER_CPU(u64, airlock_halt_poll_hits);
static DEFINE_PER_CPU(u64, airlock_halt_poll_misses);

static unsigned int halt_poll_ns = 200000;
module_param(halt_poll_ns, uint, 0644);
MODULE_PARM_DESC(halt_poll_ns, "Max halt-polling window in nanoseconds (0 disables)");

static unsigned int halt_poll_ns_grow = 2;
module_param(halt_poll_ns_grow, uint, 0644);
MODULE_PARM_DESC(halt_poll_ns_grow, "Multiplicative halt-poll grow factor");

static unsigned int halt_poll_ns_grow_start = 10000;
module_param(halt_poll_ns_grow_start, uint, 0644);
MODULE_PARM_DESC(halt_poll_ns_grow_start, "Initial non-zero halt-poll window in nanoseconds");

static unsigned int halt_poll_ns_shrink = 2;
module_param(halt_poll_ns_shrink, uint, 0644);
MODULE_PARM_DESC(halt_poll_ns_shrink, "Divisor to shrink halt-poll window (0 resets to 0)");

#if defined(X86_VIRT_ARBITER_API) && defined(CONFIG_PREEMPT_NOTIFIERS)
static DEFINE_MUTEX(airlock_vcpu_preempt_lock);
static unsigned int airlock_vcpu_preempt_refs;

struct airlock_vcpu_preempt_ctx {
    struct preempt_notifier pn;
    bool active;
};

static void airlock_vcpu_sched_out(struct preempt_notifier *pn,
                                   struct task_struct *next)
{
    (void)pn;
    (void)next;
    airlock_vmx_hoist_flush_this_cpu();
}

static void airlock_vcpu_sched_in(struct preempt_notifier *pn, int cpu)
{
    (void)pn;
    (void)cpu;
}

static struct preempt_ops airlock_vcpu_preempt_ops = {
    .sched_in = airlock_vcpu_sched_in,
    .sched_out = airlock_vcpu_sched_out,
};
#endif

bool airlock_kapi_vcpu_preempt_register(void *storage)
{
    if (!storage)
        return false;
    memset(storage, 0, sizeof(struct airlock_vcpu_preempt_storage));
#if defined(X86_VIRT_ARBITER_API) && defined(CONFIG_PREEMPT_NOTIFIERS)
    {
        struct airlock_vcpu_preempt_ctx *p = storage;

        BUILD_BUG_ON(sizeof(struct airlock_vcpu_preempt_ctx) >
                     sizeof(struct airlock_vcpu_preempt_storage));
        if (!boot_cpu_has(X86_FEATURE_VMX))
            return false;

        mutex_lock(&airlock_vcpu_preempt_lock);
        if (airlock_vcpu_preempt_refs++ == 0)
            preempt_notifier_inc();
        mutex_unlock(&airlock_vcpu_preempt_lock);

        preempt_notifier_init(&p->pn, &airlock_vcpu_preempt_ops);
        preempt_notifier_register(&p->pn);
        p->active = true;
        return true;
    }
#else
    return false;
#endif
}

void airlock_kapi_vcpu_preempt_unregister(void *storage)
{
#if defined(X86_VIRT_ARBITER_API) && defined(CONFIG_PREEMPT_NOTIFIERS)
    struct airlock_vcpu_preempt_ctx *p = storage;

    if (!p || !p->active)
        return;

    preempt_disable();
    airlock_vmx_hoist_flush_this_cpu();
    preempt_notifier_unregister(&p->pn);
    preempt_enable();
    p->active = false;

    mutex_lock(&airlock_vcpu_preempt_lock);
    if (airlock_vcpu_preempt_refs > 0 && --airlock_vcpu_preempt_refs == 0)
        preempt_notifier_dec();
    mutex_unlock(&airlock_vcpu_preempt_lock);
#else
    (void)storage;
#endif
}

void airlock_kapi_vmx_hoist_flush(void)
{
#ifdef X86_VIRT_ARBITER_API
    preempt_disable();
    airlock_vmx_hoist_flush_this_cpu();
    preempt_enable();
#endif
}

void airlock_kapi_halt_poll_params(u64 *out_max_ns, u64 *out_grow_start_ns,
                                   u32 *out_grow, u32 *out_shrink)
{
    if (out_max_ns)
        *out_max_ns = (u64)READ_ONCE(halt_poll_ns);
    if (out_grow_start_ns)
        *out_grow_start_ns = (u64)READ_ONCE(halt_poll_ns_grow_start);
    if (out_grow)
        *out_grow = READ_ONCE(halt_poll_ns_grow);
    if (out_shrink)
        *out_shrink = READ_ONCE(halt_poll_ns_shrink);
}

bool airlock_kapi_can_halt_poll(void)
{
    return single_task_running() && !need_resched() && !local_softirq_pending();
}

void airlock_kapi_halt_poll_record(bool hit)
{
    preempt_disable();
    if (hit)
        this_cpu_inc(airlock_halt_poll_hits);
    else
        this_cpu_inc(airlock_halt_poll_misses);
    preempt_enable();
}

u32 airlock_kapi_num_possible_cpus(void)
{
    return (u32)num_possible_cpus();
}

u32 airlock_kapi_raw_smp_processor_id(void)
{
    return (u32)raw_smp_processor_id();
}

uintptr_t airlock_kapi_current_task(void)
{
    return (uintptr_t)current;
}

u64 airlock_kapi_ktime_get_ns(void)
{
    return ktime_get_ns();
}

u64 airlock_kapi_ktime_get_real_ns(void)
{
    return ktime_get_real_ns();
}

u32 airlock_kapi_tsc_khz(void)
{
    return tsc_khz;
}

static void airlock_kick_ipi_noop(void *info)
{
    (void)info;
}

void airlock_kapi_send_reschedule(u32 cpu)
{
    unsigned long flags;
    raw_spinlock_t *lock;

    if (cpu >= nr_cpu_ids || !cpu_online(cpu))
        return;
    lock = &per_cpu(airlock_kick_csd_lock, cpu);
    raw_spin_lock_irqsave(lock, flags);
    smp_call_function_single_async((int)cpu, &per_cpu(airlock_kick_csd, cpu));
    raw_spin_unlock_irqrestore(lock, flags);
}

void airlock_kapi_cond_resched(void)
{
    cond_resched();
}

bool airlock_kapi_signal_pending(void)
{
    return signal_pending(current);
}

bool airlock_kapi_need_resched(void)
{
    return need_resched() || signal_pending(current) || kthread_should_stop();
}

static inline bool airlock_task_aborting(void)
{
    return fatal_signal_pending(current) ||
           ((current->flags & PF_KTHREAD) && kthread_should_stop());
}

int airlock_kapi_alloc_contig_pages(u32 order, int nid, u64 *out_phys, void **out_virt)
{
    u64 wasm_saved = airlock_wasm_sleep_begin();
    gfp_t gfp = (in_atomic() ? GFP_ATOMIC : (GFP_KERNEL | __GFP_RETRY_MAYFAIL)) | __GFP_ZERO;
    struct page *p;

    p = (nid < 0) ? alloc_pages(gfp, order) : alloc_pages_node(nid, gfp, order);
    airlock_wasm_sleep_end(wasm_saved);
    if (!p)
        return -ENOMEM;
    *out_phys = page_to_phys(p);
    *out_virt = page_address(p);
    return 0;
}

void airlock_kapi_free_contig_pages(u64 phys, u32 order)
{
    if (!phys)
        return;
    __free_pages(phys_to_page(phys), order);
}

void *airlock_kapi_phys_to_virt(u64 phys)
{
    return (u8 *)page_address(phys_to_page(phys)) + (phys & ~PAGE_MASK);
}

#ifdef X86_VIRT_ARBITER_API
static int airlock_alloc_percpu_areas(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        if (boot_cpu_has(X86_FEATURE_SVM)) {
            int nid = cpu_to_node(cpu);
            struct page *vms = alloc_pages_node(nid, GFP_KERNEL | __GFP_ZERO, 0);

            if (!vms)
                return -ENOMEM;
            per_cpu(airlock_host_vmsave_page, cpu) = vms;
            per_cpu(airlock_host_vmsave_pa, cpu) = page_to_phys(vms);
        }
        INIT_LIST_HEAD(&per_cpu(airlock_loaded_vmcss, cpu));
        per_cpu(airlock_current_vmcs_pa, cpu) = ~0ULL;
        atomic_set(&per_cpu(airlock_vcpu_home_count, cpu), 0);
        per_cpu(airlock_host_vmsave_cache, cpu).task = NULL;
        per_cpu(airlock_host_vmsave_cache, cpu).csw = 0;
        INIT_CSD(&per_cpu(airlock_kick_csd, cpu), airlock_kick_ipi_noop, NULL);
        raw_spin_lock_init(&per_cpu(airlock_kick_csd_lock, cpu));
    }
    return 0;
}

static void airlock_free_percpu_areas(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        struct page *vms = per_cpu(airlock_host_vmsave_page, cpu);

        if (vms) {
            __free_page(vms);
            per_cpu(airlock_host_vmsave_page, cpu) = NULL;
            per_cpu(airlock_host_vmsave_pa, cpu) = 0;
        }
    }
}

static void airlock_virt_claim_this_cpu(void *err_ptr)
{
    int r;

    if (this_cpu_read(airlock_virt_cpu_ref))
        return;
    if (!airlock_virt_feat) {
        if (err_ptr)
            WRITE_ONCE(*(int *)err_ptr, -EOPNOTSUPP);
        return;
    }

    r = x86_virt_get_ref(airlock_virt_feat);
    if (r) {
        pr_err("x86_virt_get_ref(%d) failed on cpu %u: %d\n",
               airlock_virt_feat, smp_processor_id(), r);
        if (err_ptr)
            WRITE_ONCE(*(int *)err_ptr, r);
        return;
    }
    this_cpu_write(airlock_virt_cpu_ref, true);
}

static int airlock_virt_claim_locked(void)
{
    int err = 0;

    lockdep_assert_held(&airlock_virt_lock);
    WRITE_ONCE(airlock_virt_claim_enabled, true);
    on_each_cpu(airlock_virt_claim_this_cpu, &err, 1);
    return READ_ONCE(err);
}

static void airlock_virt_release_locked(void)
{
    lockdep_assert_held(&airlock_virt_lock);
    WRITE_ONCE(airlock_virt_claim_enabled, false);
    on_each_cpu(airlock_virt_release_this_cpu, NULL, 1);
}

static int airlock_virt_cpu_online(unsigned int cpu)
{
    int err = 0;

    (void)cpu;
    preempt_disable();
    if (!READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting) &&
        READ_ONCE(airlock_virt_claim_enabled))
        airlock_virt_claim_this_cpu(&err);
    preempt_enable();
    return err;
}

static int airlock_virt_cpu_offline(unsigned int cpu)
{
    unsigned long flags;

    (void)cpu;
    local_irq_save(flags);
    airlock_virt_release_this_cpu(NULL);
    local_irq_restore(flags);
    return 0;
}

static int airlock_virt_vm_get(void)
{
    int ret = 0;

    if (!airlock_virt_feat)
        return 0;

    cpus_read_lock();
    mutex_lock(&airlock_virt_lock);
    if (READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting)) {
        ret = -EBUSY;
        goto out_unlock;
    }
    airlock_virt_active_vms++;
    WRITE_ONCE(airlock_virt_active_vms_fast, airlock_virt_active_vms);
    if (airlock_virt_active_vms == 1) {
        ret = airlock_virt_claim_locked();
        if (ret) {
            airlock_virt_active_vms--;
            WRITE_ONCE(airlock_virt_active_vms_fast, airlock_virt_active_vms);
            airlock_virt_release_locked();
        }
    }
out_unlock:
    mutex_unlock(&airlock_virt_lock);
    cpus_read_unlock();
    return ret;
}

static void airlock_virt_vm_put(void)
{
    if (!airlock_virt_feat)
        return;

    cpus_read_lock();
    mutex_lock(&airlock_virt_lock);
    if (airlock_virt_active_vms > 0)
        airlock_virt_active_vms--;
    WRITE_ONCE(airlock_virt_active_vms_fast, airlock_virt_active_vms);
    if (airlock_virt_active_vms == 0)
        airlock_virt_release_locked();
    mutex_unlock(&airlock_virt_lock);
    cpus_read_unlock();
}

static int airlock_syscore_suspend(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    if (airlock_virt_feat)
        airlock_virt_release_this_cpu(NULL);
    return 0;
}

static void airlock_syscore_resume(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    if (!airlock_virt_feat)
        return;

    this_cpu_write(airlock_bp_spec_reduce_set, false);
    this_cpu_write(airlock_host_vmsave_cache.task, NULL);
    if (!READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting) &&
        READ_ONCE(airlock_virt_active_vms_fast) > 0)
        airlock_virt_claim_this_cpu(NULL);
}

static void airlock_syscore_shutdown(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    WRITE_ONCE(airlock_rebooting, true);
    if (airlock_virt_feat)
        on_each_cpu(airlock_virt_release_this_cpu, NULL, 1);
}
#else /* !X86_VIRT_ARBITER_API */
static int airlock_alloc_percpu_areas(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        int nid = cpu_to_node(cpu);
        struct page *hs = alloc_pages_node(nid, GFP_KERNEL | __GFP_ZERO, 0);
        struct page *vms = alloc_pages_node(nid, GFP_KERNEL | __GFP_ZERO, 0);
        struct page *vx = alloc_pages_node(nid, GFP_KERNEL | __GFP_ZERO, 0);

        if (!hs || !vms || !vx) {
            if (hs)
                __free_page(hs);
            if (vms)
                __free_page(vms);
            if (vx)
                __free_page(vx);
            return -ENOMEM;
        }
        per_cpu(airlock_hsave_page, cpu) = hs;
        per_cpu(airlock_host_vmsave_page, cpu) = vms;
        per_cpu(airlock_vmxon_page, cpu) = vx;
        per_cpu(airlock_hsave_pa, cpu) = page_to_phys(hs);
        per_cpu(airlock_host_vmsave_pa, cpu) = page_to_phys(vms);
        per_cpu(airlock_vmxon_pa, cpu) = page_to_phys(vx);
        per_cpu(airlock_host_vmsave_cache, cpu).task = NULL;
        per_cpu(airlock_host_vmsave_cache, cpu).csw = 0;
        INIT_CSD(&per_cpu(airlock_kick_csd, cpu), airlock_kick_ipi_noop, NULL);
        raw_spin_lock_init(&per_cpu(airlock_kick_csd_lock, cpu));
    }
    return 0;
}

static void airlock_free_percpu_areas(void)
{
    int cpu;

    for_each_possible_cpu(cpu) {
        struct page *hs = per_cpu(airlock_hsave_page, cpu);
        struct page *vms = per_cpu(airlock_host_vmsave_page, cpu);
        struct page *vx = per_cpu(airlock_vmxon_page, cpu);

        if (hs) {
            __free_page(hs);
            per_cpu(airlock_hsave_page, cpu) = NULL;
            per_cpu(airlock_hsave_pa, cpu) = 0;
        }
        if (vms) {
            __free_page(vms);
            per_cpu(airlock_host_vmsave_page, cpu) = NULL;
            per_cpu(airlock_host_vmsave_pa, cpu) = 0;
        }
        if (vx) {
            __free_page(vx);
            per_cpu(airlock_vmxon_page, cpu) = NULL;
            per_cpu(airlock_vmxon_pa, cpu) = 0;
        }
    }
}

static void airlock_svm_claim_this_cpu(void *unused)
{
    unsigned int cpu = smp_processor_id();
    u64 orig_efer = 0, orig_hsave = 0;

    (void)unused;
    if (per_cpu(airlock_svm_owned, cpu))
        return;

    rdmsrq(MSR_EFER, orig_efer);
    rdmsrq(MSR_VM_HSAVE_PA, orig_hsave);
    if (orig_hsave == 0 && !(orig_efer & EFER_SVME)) {
        wrmsrq(MSR_EFER, orig_efer | EFER_SVME);
        wrmsrq(MSR_VM_HSAVE_PA, per_cpu(airlock_hsave_pa, cpu));
        per_cpu(airlock_svm_owned, cpu) = true;
    }
}

static void airlock_svm_release_this_cpu(void *unused)
{
    unsigned int cpu = smp_processor_id();
    u64 efer = 0;

    (void)unused;
    per_cpu(airlock_host_vmsave_cache, cpu).task = NULL;
    if (!per_cpu(airlock_svm_owned, cpu))
        return;

    wrmsrq(MSR_VM_HSAVE_PA, 0);
    rdmsrq(MSR_EFER, efer);
    if (efer & EFER_SVME)
        wrmsrq(MSR_EFER, efer & ~EFER_SVME);
    per_cpu(airlock_svm_owned, cpu) = false;
    per_cpu(airlock_bp_spec_reduce_set, cpu) = false;
}

static void airlock_svm_claim_locked(void)
{
    lockdep_assert_held(&airlock_svm_lock);
    WRITE_ONCE(airlock_svm_claim_enabled, true);
    on_each_cpu(airlock_svm_claim_this_cpu, NULL, 1);
}

static void airlock_svm_release_locked(void)
{
    lockdep_assert_held(&airlock_svm_lock);
    WRITE_ONCE(airlock_svm_claim_enabled, false);
    on_each_cpu(airlock_svm_release_this_cpu, NULL, 1);
}

static int airlock_svm_cpu_online(unsigned int cpu)
{
    unsigned long flags;

    (void)cpu;
    local_irq_save(flags);
    if (!READ_ONCE(airlock_rebooting) && READ_ONCE(airlock_svm_claim_enabled))
        airlock_svm_claim_this_cpu(NULL);
    local_irq_restore(flags);
    return 0;
}

static int airlock_svm_cpu_offline(unsigned int cpu)
{
    unsigned long flags;

    (void)cpu;
    local_irq_save(flags);
    airlock_svm_release_this_cpu(NULL);
    local_irq_restore(flags);
    return 0;
}

static int airlock_virt_vm_get(void)
{
    if (!boot_cpu_has(X86_FEATURE_SVM))
        return 0;

    cpus_read_lock();
    mutex_lock(&airlock_svm_lock);
    airlock_svm_active_vms++;
    WRITE_ONCE(airlock_svm_active_vms_fast, airlock_svm_active_vms);
    if (!READ_ONCE(airlock_rebooting) &&
        airlock_svm_active_vms == 1 &&
        !READ_ONCE(airlock_svm_kvm_present))
        airlock_svm_claim_locked();
    mutex_unlock(&airlock_svm_lock);
    cpus_read_unlock();
    return 0;
}

static void airlock_virt_vm_put(void)
{
    if (!boot_cpu_has(X86_FEATURE_SVM))
        return;

    cpus_read_lock();
    mutex_lock(&airlock_svm_lock);
    if (airlock_svm_active_vms > 0)
        airlock_svm_active_vms--;
    WRITE_ONCE(airlock_svm_active_vms_fast, airlock_svm_active_vms);
    if (airlock_svm_active_vms == 0)
        airlock_svm_release_locked();
    mutex_unlock(&airlock_svm_lock);
    cpus_read_unlock();
}

/*
 * `syscore` suspend/resume runs with IRQs disabled on CPU 0 without mutexes.
 * Release host EFER.SVME / VM_HSAVE_PA before suspend/shutdown and reclaim on
 * resume using lockless READ_ONCE state if VMs remain active without kvm_amd.
 */
static int airlock_syscore_suspend(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    if (boot_cpu_has(X86_FEATURE_SVM) && this_cpu_read(airlock_svm_owned))
        airlock_svm_release_this_cpu(NULL);
    return 0;
}

static void airlock_syscore_resume(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    if (!boot_cpu_has(X86_FEATURE_SVM))
        return;

    this_cpu_write(airlock_bp_spec_reduce_set, false);
    this_cpu_write(airlock_host_vmsave_cache.task, NULL);
    if (!READ_ONCE(airlock_rebooting) &&
        READ_ONCE(airlock_svm_active_vms_fast) > 0 &&
        !READ_ONCE(airlock_svm_kvm_present))
        airlock_svm_claim_this_cpu(NULL);
}

static void airlock_syscore_shutdown(AIRLOCK_SYSCORE_ARGS)
{
    AIRLOCK_SYSCORE_UNUSED();
    WRITE_ONCE(airlock_rebooting, true);
    if (boot_cpu_has(X86_FEATURE_SVM) && this_cpu_read(airlock_svm_owned))
        airlock_svm_release_this_cpu(NULL);
}
#endif /* X86_VIRT_ARBITER_API */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
static const struct syscore_ops airlock_syscore_ops = {
    .suspend  = airlock_syscore_suspend,
    .resume   = airlock_syscore_resume,
    .shutdown = airlock_syscore_shutdown,
};

static struct syscore airlock_syscore = {
    .ops = &airlock_syscore_ops,
};
#define airlock_register_syscore()   register_syscore(&airlock_syscore)
#define airlock_unregister_syscore() unregister_syscore(&airlock_syscore)
#else
static struct syscore_ops airlock_syscore_ops = {
    .suspend  = airlock_syscore_suspend,
    .resume   = airlock_syscore_resume,
    .shutdown = airlock_syscore_shutdown,
};
#define airlock_register_syscore()   register_syscore_ops(&airlock_syscore_ops)
#define airlock_unregister_syscore() unregister_syscore_ops(&airlock_syscore_ops)
#endif

/* =========================================================================
 * Waitqueues (`airlock_wq`) & Kernel Threads (`airlock_kthread`)
 * ========================================================================= */

struct airlock_wq {
    wait_queue_head_t head;
    atomic_t kicked;
};

struct airlock_wq *airlock_kapi_wq_alloc(void)
{
    u64 wasm_saved = airlock_wasm_sleep_begin();
    struct airlock_wq *wq = kzalloc(sizeof(*wq), GFP_KERNEL);

    airlock_wasm_sleep_end(wasm_saved);
    if (!wq)
        return NULL;
    init_waitqueue_head(&wq->head);
    atomic_set(&wq->kicked, 0);
    return wq;
}

void airlock_kapi_wq_wake(struct airlock_wq *wq)
{
    if (!wq)
        return;
    atomic_set(&wq->kicked, 1);
    wake_up_interruptible(&wq->head);
}

void airlock_kapi_wq_clear_kicked(struct airlock_wq *wq)
{
    if (wq)
        atomic_xchg(&wq->kicked, 0);
}

int airlock_kapi_wq_wait_ns(struct airlock_wq *wq, u64 timeout_ns)
{
    if (!wq)
        return -EINVAL;
    if (atomic_xchg(&wq->kicked, 0))
        return 0;

    if (timeout_ns == U64_MAX) {
        long rc = wait_event_interruptible(
            wq->head,
            atomic_xchg(&wq->kicked, 0) || kthread_should_stop());
        return rc < 0 ? (int)rc : 0;
    } else {
        ktime_t kt = ns_to_ktime(timeout_ns);
        long rc = wait_event_interruptible_hrtimeout(
            wq->head,
            atomic_xchg(&wq->kicked, 0) || kthread_should_stop(),
            kt);
        return (rc < 0 && rc != -ETIME) ? (int)rc : 0;
    }
}

void airlock_kapi_wq_free(struct airlock_wq *wq)
{
    kfree(wq);
}

struct airlock_kthread {
    struct task_struct *task;
    airlock_kthread_fn_t fn;
    void *opaque;
#ifdef X86_VIRT_ARBITER_API
    cpumask_var_t orig_mask;
    int home_cpu;
    bool is_vcpu;
    bool restore_mask_on_start;
#endif
#ifdef CONFIG_KCOV
    struct kcov_common_handle_id kcov_handle;
#endif
};

#ifdef X86_VIRT_ARBITER_API
static int airlock_pick_preferred_cpu(const struct cpumask *allowed,
                                      int avoid_cpu,
                                      bool prefer_existing_airlock)
{
    int tier1_cpu = -1, tier1_load = INT_MAX;
    int tier2_cpu = -1, tier2_load = INT_MAX;
    int c;

    for (c = nr_cpu_ids - 1; c >= 0; c--) {
        const struct x86_virt_owner_ops *owner;
        int load;

        if (c == avoid_cpu || !cpu_online(c) || !cpumask_test_cpu(c, allowed))
            continue;

        owner = READ_ONCE(per_cpu(x86_virt_cpu_owner, c));
        if (owner != NULL && owner != &airlock_virt_owner)
            continue;

        load = atomic_read(&per_cpu(airlock_vcpu_home_count, c));
        if (prefer_existing_airlock ? (owner == &airlock_virt_owner) : (owner == NULL)) {
            if (load < tier1_load) {
                tier1_load = load;
                tier1_cpu = c;
            }
        } else {
            if (load < tier2_load) {
                tier2_load = load;
                tier2_cpu = c;
            }
        }
    }
    return tier1_cpu >= 0 ? tier1_cpu : tier2_cpu;
}
#endif

static int airlock_kthread_entry(void *arg)
{
    struct airlock_kthread *kt = (struct airlock_kthread *)arg;

    current->timer_slack_ns = 0;
#ifdef X86_VIRT_ARBITER_API
    if (kt->restore_mask_on_start) {
        (void)set_cpus_allowed_ptr(current, kt->orig_mask);
        kt->restore_mask_on_start = false;
    }
#endif
#ifdef CONFIG_KCOV
    if (kt->kcov_handle.val)
        kcov_remote_start_common(kt->kcov_handle);
#endif
    airlock_abi_call_kthread(kt->fn, kt->opaque);
#ifdef CONFIG_KCOV
    if (kt->kcov_handle.val)
        kcov_remote_stop();
#endif

    /*
     * Park cleanly if the guest exited autonomously so `kthread_stop()` in
     * `airlock_kapi_kthread_stop` always joins without races.
     */
    while (!kthread_should_stop()) {
        set_current_state(TASK_INTERRUPTIBLE);
        if (!kthread_should_stop())
            schedule();
    }
    __set_current_state(TASK_RUNNING);
    return 0;
}

int airlock_kapi_kthread_spawn(airlock_kthread_fn_t fn, void *opaque,
                               const char *name, size_t name_len,
                               struct airlock_kthread **out_kt)
{
    struct airlock_kthread *kt;
    struct task_struct *task;

    kt = kzalloc(sizeof(*kt), GFP_KERNEL);
    if (!kt)
        return -ENOMEM;
    kt->fn = fn;
    kt->opaque = opaque;
    if (name && name_len)
        kmsan_unpoison_memory(name, name_len);
#ifdef X86_VIRT_ARBITER_API
    if (!zalloc_cpumask_var(&kt->orig_mask, GFP_KERNEL)) {
        kfree(kt);
        return -ENOMEM;
    }
    cpumask_copy(kt->orig_mask, current->cpus_ptr);
    if (!cpumask_intersects(kt->orig_mask, cpu_online_mask))
        cpumask_copy(kt->orig_mask, cpu_possible_mask);
    kt->home_cpu = -1;
    kt->is_vcpu = (name && name_len >= 13 && memcmp(name, "airlock-vcpu/", 13) == 0);
#endif
#ifdef CONFIG_KCOV
    kt->kcov_handle = kcov_common_handle();
#endif

    task = kthread_create_on_node(airlock_kthread_entry, kt, NUMA_NO_NODE,
                                  "%.*s", (int)name_len, name);
    if (IS_ERR(task)) {
        int err = PTR_ERR(task);
#ifdef X86_VIRT_ARBITER_API
        free_cpumask_var(kt->orig_mask);
#endif
        kfree(kt);
        return err;
    }

#ifdef X86_VIRT_ARBITER_API
    if (cpumask_weight(kt->orig_mask) == 1) {
        (void)set_cpus_allowed_ptr(task, kt->orig_mask);
    } else if (kt->is_vcpu) {
        int best = airlock_pick_preferred_cpu(kt->orig_mask, -1, false);

        if (best >= 0 && set_cpus_allowed_ptr(task, cpumask_of(best)) == 0) {
            atomic_inc(&per_cpu(airlock_vcpu_home_count, best));
            kt->home_cpu = best;
            kt->restore_mask_on_start = true;
        } else if (!cpumask_equal(kt->orig_mask, cpu_possible_mask)) {
            (void)set_cpus_allowed_ptr(task, kt->orig_mask);
        }
    } else if (!cpumask_equal(kt->orig_mask, cpu_possible_mask)) {
        (void)set_cpus_allowed_ptr(task, kt->orig_mask);
    }
#endif

    get_task_struct(task);
    kt->task = task;
    wake_up_process(task);
    *out_kt = kt;
    return 0;
}

bool airlock_kapi_kthread_should_stop(void)
{
    return kthread_should_stop();
}

void airlock_kapi_kthread_stop(struct airlock_kthread *kt)
{
    if (!kt)
        return;
    if (kt->task) {
        kthread_stop(kt->task);
        put_task_struct(kt->task);
        kt->task = NULL;
    }
#ifdef X86_VIRT_ARBITER_API
    if (kt->home_cpu >= 0 && cpu_possible(kt->home_cpu)) {
        atomic_dec(&per_cpu(airlock_vcpu_home_count, kt->home_cpu));
        kt->home_cpu = -1;
    }
    free_cpumask_var(kt->orig_mask);
#endif
    kfree(kt);
}

void airlock_kapi_vcpu_idle_wakeup_hint(struct airlock_vcpu_sched_hint *hint)
{
#ifdef X86_VIRT_ARBITER_API
    const struct x86_virt_owner_ops *cur_owner;

    if (!hint)
        return;

    cur_owner = raw_cpu_read(x86_virt_cpu_owner);
    if (likely(cur_owner == &airlock_virt_owner || cur_owner == NULL)) {
        hint->clash_streak = 0;
        return;
    }

    hint->clash_streak++;
    if (hint->clash_streak >= 2 && hint->nudges_done < 4 &&
        (hint->nudges_done == 0 ||
         time_after(jiffies, (unsigned long)hint->last_nudge_jiffies + HZ / 2))) {
        cpumask_var_t saved_mask;
        int target;

        if (!alloc_cpumask_var(&saved_mask, GFP_KERNEL))
            return;

        cpumask_copy(saved_mask, current->cpus_ptr);
        if (cpumask_weight(saved_mask) > 1) {
            target = airlock_pick_preferred_cpu(saved_mask, raw_smp_processor_id(), true);
            if (target >= 0) {
                if (set_cpus_allowed_ptr(current, cpumask_of(target)) == 0) {
                    struct airlock_kthread *kt =
                        (current->flags & PF_KTHREAD) ? kthread_data(current) : NULL;

                    if (kt && kt->is_vcpu) {
                        if (kt->home_cpu >= 0 && cpu_possible(kt->home_cpu))
                            atomic_dec(&per_cpu(airlock_vcpu_home_count, kt->home_cpu));
                        atomic_inc(&per_cpu(airlock_vcpu_home_count, target));
                        kt->home_cpu = target;
                    }
                    hint->clash_streak = 0;
                    hint->nudges_done++;
                    hint->last_nudge_jiffies = (u64)jiffies;
                }
                (void)set_cpus_allowed_ptr(current, saved_mask);
            }
        }
        free_cpumask_var(saved_mask);
    }
#else
    (void)hint;
#endif
}

/* =========================================================================
 * KVM-Independent Per-Slice SVM Guest Entry + FPU/XSAVE Context Switch
 * ========================================================================= */

static __always_inline u64 airlock_xgetbv0(void)
{
    u32 eax, edx;

    asm volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((u64)edx << 32) | eax;
}

static __always_inline void airlock_xsetbv0(u64 val)
{
    u32 eax = (u32)val;
    u32 edx = (u32)(val >> 32);

    asm volatile("xsetbv" :: "c"(0), "a"(eax), "d"(edx));
}

static __always_inline void airlock_fpu_restore_guest(const u8 *fpu_buf, bool has_xsave, u32 xmask)
{
    if (has_xsave) {
        u32 hi = 0;
        asm volatile("xrstor64 %0" :: "m"(*fpu_buf), "a"(xmask), "d"(hi) : "memory");
    } else {
        asm volatile("fxrstor64 %0" :: "m"(*fpu_buf) : "memory");
    }
}

static __always_inline void airlock_fpu_save_guest(u8 *fpu_buf, bool has_xsave, u32 xmask)
{
    if (has_xsave) {
        u32 hi = 0;
        if (boot_cpu_has(X86_FEATURE_XSAVEOPT))
            asm volatile("xsaveopt64 %0" : "=m"(*fpu_buf) : "a"(xmask), "d"(hi) : "memory");
        else
            asm volatile("xsave64 %0" : "=m"(*fpu_buf) : "a"(xmask), "d"(hi) : "memory");
    } else {
        asm volatile("fxsave64 %0" : "=m"(*fpu_buf) :: "memory");
    }
}

static void __init airlock_init_xsave_caps(void)
{
    u32 d0_eax = 0, d0_ebx = 0, d0_ecx = 0, d0_edx = 0;
    u64 host_xcr0, mask;

    if (!boot_cpu_has(X86_FEATURE_XSAVE)) {
        airlock_guest_xsave_mask = 0x1ULL;
        return;
    }

    host_xcr0 = airlock_xgetbv0();
    cpuid_count(0xd, 0, &d0_eax, &d0_ebx, &d0_ecx, &d0_edx);
    mask = (host_xcr0 & (u64)d0_eax & 0x3ULL) | 0x1ULL;

    if ((host_xcr0 & 0x4ULL) && (d0_eax & 0x4U)) {
        u32 sz = 0, off = 0, ecx = 0, edx = 0;

        cpuid_count(0xd, 2, &sz, &off, &ecx, &edx);
        if (sz > 0 && (u64)off + sz <= PAGE_SIZE)
            mask |= 0x4ULL;
    }

    if ((host_xcr0 & 0xe7ULL) == 0xe7ULL &&
        ((u64)d0_eax & 0xe7ULL) == 0xe7ULL &&
        (mask & 0x7ULL) == 0x7ULL &&
        boot_cpu_has(X86_FEATURE_AVX512F)) {
        bool fits = true;
        int sub;

        for (sub = 5; sub <= 7; sub++) {
            u32 sz = 0, off = 0, ecx = 0, edx = 0;

            cpuid_count(0xd, sub, &sz, &off, &ecx, &edx);
            if (sz == 0 || (u64)off + sz > PAGE_SIZE) {
                fits = false;
                break;
            }
        }
        if (fits)
            mask |= 0xe0ULL;
    }

    if ((host_xcr0 & AIRLOCK_XFEATURE_MASK_PKRU) &&
        ((u64)d0_eax & AIRLOCK_XFEATURE_MASK_PKRU) &&
        boot_cpu_has(X86_FEATURE_PKU) &&
        boot_cpu_has(X86_FEATURE_OSPKE)) {
        u32 sz = 0, off = 0, ecx = 0, edx = 0;

        cpuid_count(0xd, 9, &sz, &off, &ecx, &edx);
        if (sz > 0 && (u64)off + sz <= PAGE_SIZE)
            mask |= AIRLOCK_XFEATURE_MASK_PKRU;
    }

    airlock_guest_xsave_mask = mask;
}

u64 airlock_kapi_host_xcr0_allow_mask(void)
{
    return airlock_guest_xsave_mask;
}

u64 airlock_kapi_host_arch_caps(void)
{
    const u64 safe_mask =
        (1ULL << 0)  | /* RDCL_NO (no Meltdown -> disables KPTI) */
        (1ULL << 1)  | /* IBRS_ALL (eIBRS -> disables software Retpolines) */
        (1ULL << 2)  | /* RSBA */
        (1ULL << 3)  | /* SKIP_L1DFL_VMENTRY */
        (1ULL << 4)  | /* SSB_NO */
        (1ULL << 5)  | /* MDS_NO */
        (1ULL << 6)  | /* PSCHANGE_MC_NO */
        (1ULL << 8)  | /* TAA_NO */
        (1ULL << 13) | /* SBDR_SSDP_NO */
        (1ULL << 14) | /* FBSDP_NO */
        (1ULL << 15) | /* PSDP_NO */
        (1ULL << 24) | /* PBRSB_NO */
        (1ULL << 26) | /* GDS_NO */
        (1ULL << 29);  /* BHI_NO */
    u64 val = 0;

    if (!boot_cpu_has(X86_FEATURE_ARCH_CAPABILITIES))
        return 0;
    if (rdmsrq_safe(0x10a, &val) != 0)
        return 0;
    return val & safe_mask;
}

/* VMCB `control.guest_asid` (0x058) and `control.tlb_ctl` (0x05c) (verified in svm.rs). */
#define AIRLOCK_VMCB_GUEST_ASID_OFFSET 0x058
#define AIRLOCK_VMCB_TLB_CTL_OFFSET    0x05c
#define AIRLOCK_TLB_FLUSH_ASID         3

void airlock_kapi_guest_fpu_ctx_init(struct airlock_guest_fpu_ctx *ctx)
{
    BUILD_BUG_ON(sizeof(struct airlock_guest_fpu_ctx) != 8);
    if (!ctx)
        return;
#ifdef X86_KERNEL_FPU_GUEST_API
    kernel_fpu_guest_init(&ctx->kctx);
#else
    ctx->last_cpu = -1;
#endif
    ctx->guest_pkru = 0;
}

void airlock_kapi_guest_fpu_ctx_invalidate(struct airlock_guest_fpu_ctx *ctx)
{
    if (!ctx)
        return;
#ifdef X86_KERNEL_FPU_GUEST_API
    kernel_fpu_guest_invalidate(&ctx->kctx);
#else
    WRITE_ONCE(ctx->last_cpu, -1);
#endif
    ctx->guest_pkru = 0;
}

void airlock_kapi_guest_fpu_load(void *fpu_buf, struct airlock_guest_fpu_ctx *fpu_ctx,
                                 u64 guest_xcr0, u64 guest_tsc_aux,
                                 u64 *out_host_xcr0, u64 *out_host_tsc_aux,
                                 u32 *out_host_pkru)
{
    bool has_xsave = boot_cpu_has(X86_FEATURE_XSAVE);
    bool fpu_hot = false;
    u64 host_xcr0 = 0;
    u32 xmask = 0x7;
    u32 host_pkru = 0;
    u64 host_tsc_aux = 0;

#ifdef X86_KERNEL_FPU_GUEST_API
    fpu_hot = kernel_fpu_begin_guest(fpu_ctx ? &fpu_ctx->kctx : NULL);
#else
    kernel_fpu_begin_mask(0);
#endif

    if (has_xsave) {
        host_xcr0 = airlock_xgetbv0();
        xmask = (u32)(host_xcr0 & airlock_guest_xsave_mask);
        if ((xmask & AIRLOCK_XFEATURE_MASK_PKRU) && boot_cpu_has(X86_FEATURE_OSPKE))
            host_pkru = rdpkru();
    }
    *out_host_xcr0 = host_xcr0;
    *out_host_pkru = host_pkru;

    if (!fpu_hot) {
        this_cpu_inc(airlock_fpu_lazy_misses);
        /* Restore guest XSTATE with full host XCR0 enabled before narrowing to guest XCR0. */
        airlock_fpu_restore_guest((const u8 *)fpu_buf, has_xsave, xmask);
    } else {
        this_cpu_inc(airlock_fpu_lazy_hits);
        if (has_xsave && (xmask & AIRLOCK_XFEATURE_MASK_PKRU) &&
            boot_cpu_has(X86_FEATURE_OSPKE) && fpu_ctx &&
            fpu_ctx->guest_pkru != host_pkru)
            wrpkru(fpu_ctx->guest_pkru);
    }
    if (unlikely(has_xsave && (guest_xcr0 & host_xcr0) == guest_xcr0 && guest_xcr0 != host_xcr0))
        airlock_xsetbv0(guest_xcr0);

#ifdef X86_VIRT_ARBITER_API
    /*
     * Claim CPU virtualization ownership before reading/writing MSR_TSC_AUX:
     * if KVM ran earlier on this CPU, its deferred user_return_notifier may
     * still hold KVM's guest TSC_AUX until __x86_virt_switch_owner() fires it.
     */
    preempt_disable();
#ifdef CONFIG_USER_RETURN_NOTIFIER
    if (likely(!READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting) &&
               this_cpu_read(airlock_virt_cpu_ref))) {
        x86_virt_claim_cpu(&airlock_virt_owner);
        if (boot_cpu_has(X86_FEATURE_RDTSCP)) {
            airlock_tsc_aux_set_guest_irqoff(guest_tsc_aux);
            host_tsc_aux = guest_tsc_aux;
        }
    }
#else
    if (likely(!READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting) &&
               this_cpu_read(airlock_virt_cpu_ref)))
        x86_virt_claim_cpu(&airlock_virt_owner);
    if (boot_cpu_has(X86_FEATURE_RDTSCP)) {
        rdmsrq(MSR_TSC_AUX, host_tsc_aux);
        if (host_tsc_aux != guest_tsc_aux)
            wrmsrq(MSR_TSC_AUX, guest_tsc_aux);
    }
#endif
    preempt_enable();
#else
    if (boot_cpu_has(X86_FEATURE_RDTSCP)) {
        rdmsrq(MSR_TSC_AUX, host_tsc_aux);
        if (host_tsc_aux != guest_tsc_aux)
            wrmsrq(MSR_TSC_AUX, guest_tsc_aux);
    }
#endif
    *out_host_tsc_aux = host_tsc_aux;
}

void airlock_kapi_guest_fpu_put(void *fpu_buf, struct airlock_guest_fpu_ctx *fpu_ctx,
                                u64 host_xcr0, u64 host_tsc_aux, u64 guest_tsc_aux,
                                u32 host_pkru, bool keep_vmx_hoist)
{
    bool has_xsave = boot_cpu_has(X86_FEATURE_XSAVE);
    u32 xmask = (u32)(host_xcr0 & airlock_guest_xsave_mask);

#if defined(X86_VIRT_ARBITER_API) && defined(CONFIG_PREEMPT_NOTIFIERS)
    if (!keep_vmx_hoist)
        airlock_vmx_hoist_flush_this_cpu();
#else
    (void)keep_vmx_hoist;
    airlock_vmx_hoist_flush_this_cpu();
#endif

#if defined(X86_VIRT_ARBITER_API) && defined(CONFIG_USER_RETURN_NOTIFIER)
    /*
     * Host MSR_TSC_AUX is restored lazily via user_return_notifier (or eagerly
     * on owner switch / suspend / CPU offline / module exit), so skip wrmsrq here.
     */
    (void)host_tsc_aux;
    (void)guest_tsc_aux;
#else
    if (boot_cpu_has(X86_FEATURE_RDTSCP) && host_tsc_aux != guest_tsc_aux)
        wrmsrq(MSR_TSC_AUX, host_tsc_aux);
#endif

    if (unlikely(has_xsave && airlock_xgetbv0() != host_xcr0))
        airlock_xsetbv0(host_xcr0);
    airlock_fpu_save_guest((u8 *)fpu_buf, has_xsave, xmask);
    if (has_xsave && (xmask & AIRLOCK_XFEATURE_MASK_PKRU) &&
        boot_cpu_has(X86_FEATURE_OSPKE)) {
        u32 cur_pkru = rdpkru();

        if (fpu_ctx)
            fpu_ctx->guest_pkru = cur_pkru;
        if (cur_pkru != host_pkru)
            wrpkru(host_pkru);
    }

#ifdef X86_KERNEL_FPU_GUEST_API
    kernel_fpu_end_guest(fpu_ctx ? &fpu_ctx->kctx : NULL);
#else
    (void)fpu_ctx;
    kernel_fpu_end();
#endif
}

#ifndef X86_VIRT_ARBITER_API
static noinline void airlock_svm_write_tsc_ratio(u64 ratio)
{
    wrmsrq(MSR_AMD64_TSC_RATIO, ratio);
}
#endif

static __always_inline int airlock_clgi_safe(void)
{
    asm goto("1: clgi\n\t"
             _ASM_EXTABLE(1b, %l[fault])
             ::: "memory" : fault);
    return 0;
fault:
    return -EFAULT;
}

static __always_inline void airlock_stgi_safe(void)
{
    asm goto("1: stgi\n\t"
             _ASM_EXTABLE(1b, %l[fault])
             ::: "memory" : fault);
fault:
    return;
}

static __always_inline int airlock_svm_enter_once(u64 *gprs, u64 vmcb_pa,
                                                  u64 my_vmsave,
                                                  int do_host_vmsave)
{
    int vm_rc = airlock_clgi_safe();

    if (likely(vm_rc == 0)) {
        raw_local_irq_enable();

        amd_clear_divider();
        vm_rc = airlock_svm_vmrun(gprs, vmcb_pa, my_vmsave, do_host_vmsave);

        if (vm_rc == 0 && cpu_feature_enabled(X86_FEATURE_IBPB_ON_VMEXIT))
            wrmsrq(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);

        raw_local_irq_disable();
        airlock_stgi_safe();
    }
    return vm_rc;
}

int airlock_kapi_svm_asid_range(u32 *out_min, u32 *out_max)
{
    if (!out_min || !out_max)
        return -EINVAL;
#ifdef X86_VIRT_ARBITER_API
    return x86_virt_get_asid_range(X86_VIRT_ASID_SLOT_SECONDARY, out_min, out_max);
#else
    {
        u32 nasid = cpuid_ebx(SVM_CPUID_FUNC);

        if (nasid < 2)
            return -EOPNOTSUPP;
        *out_min = 1;
        *out_max = nasid - 1;
        return 0;
    }
#endif
}

int airlock_kapi_svm_run_slice(u64 *gprs, u64 vmcb_pa, void *vmcb_va,
                               const u32 *kick_flag, u32 *on_cpu_slot,
                               u32 *last_pcpu, u64 vcpu_uid)
{
    unsigned long irq_flags;
    int aborted = 0;

    local_irq_save(irq_flags);
    {
        u32 cpu = (u32)raw_smp_processor_id();
        u8 *tlb_ctl_ptr = (u8 *)vmcb_va + AIRLOCK_VMCB_TLB_CTL_OFFSET;

        WRITE_ONCE(*on_cpu_slot, cpu);
        smp_mb();

#ifdef X86_VIRT_ARBITER_API
        if (unlikely(READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting) ||
                     !this_cpu_read(airlock_virt_cpu_ref))) {
            aborted = -EFAULT;
        } else if (unlikely(__this_cpu_read(x86_virt_cpu_owner) != &airlock_virt_owner)) {
            aborted = 2;
        } else if (need_resched() || signal_pending(current) || kthread_should_stop() ||
                   READ_ONCE(*kick_flag) != 0) {
            aborted = 1;
        } else {
#else
        if (unlikely(READ_ONCE(airlock_rebooting))) {
            aborted = -EFAULT;
        } else if (need_resched() || signal_pending(current) || kthread_should_stop() ||
                   READ_ONCE(*kick_flag) != 0) {
            aborted = 1;
        } else {
#endif
            u64 my_vmsave = per_cpu(airlock_host_vmsave_pa, cpu);
            struct airlock_host_vmsave_cache *vc = this_cpu_ptr(&airlock_host_vmsave_cache);
            unsigned long csw = current->nvcsw + current->nivcsw;
            int do_host_vmsave = (vc->task != current || vc->csw != csw) ? 1 : 0;
            u32 guest_asid = *(const u32 *)((const u8 *)vmcb_va + AIRLOCK_VMCB_GUEST_ASID_OFFSET);
            u64 *asid_owner = &this_cpu_ptr(&airlock_svm_asid_owners)
                                   ->owner[guest_asid & (AIRLOCK_TLB_OWNER_SLOTS - 1)];
            unsigned long host_debugctl = get_debugctlmsr();
            int vm_rc;

            if (cpu_feature_enabled(X86_FEATURE_SRSO_BP_SPEC_REDUCE) &&
                unlikely(!this_cpu_read(airlock_bp_spec_reduce_set))) {
                u64 bp_cfg = 0;

                rdmsrq(MSR_ZEN4_BP_CFG, bp_cfg);
                if (!(bp_cfg & BIT_ULL(MSR_ZEN4_BP_CFG_BP_SPEC_REDUCE_BIT)))
                    wrmsrq(MSR_ZEN4_BP_CFG,
                           bp_cfg | BIT_ULL(MSR_ZEN4_BP_CFG_BP_SPEC_REDUCE_BIT));
                this_cpu_write(airlock_bp_spec_reduce_set, true);
            }

            if (unlikely(host_debugctl))
                update_debugctlmsr(0);

#ifdef X86_VIRT_ARBITER_API
            if (*last_pcpu != cpu || *asid_owner != vcpu_uid)
                *tlb_ctl_ptr = AIRLOCK_TLB_FLUSH_ASID;
            *last_pcpu = cpu;
            *asid_owner = vcpu_uid;

            /*
             * Arbiter holds host EFER.SVME=1 and shared MSR_VM_HSAVE_PA while active;
             * mask physical interrupts with GIF=0 (`clgi`) while setting RFLAGS.IF=1
             * so VMRUN records host IF=1 in shared HSAVE for V_INTR_MASKING exits.
             */
            vm_rc = airlock_svm_enter_once(gprs, vmcb_pa, my_vmsave, do_host_vmsave);
#else /* !X86_VIRT_ARBITER_API */
            if (likely(this_cpu_read(airlock_svm_owned))) {
                if (*last_pcpu != cpu || *asid_owner != vcpu_uid)
                    *tlb_ctl_ptr = AIRLOCK_TLB_FLUSH_ASID;
                *last_pcpu = cpu;
                *asid_owner = vcpu_uid;

                vm_rc = airlock_svm_enter_once(gprs, vmcb_pa, my_vmsave, do_host_vmsave);
            } else {
                u64 orig_efer = 0, orig_hsave = 0;
                u64 def_tsc_ratio = SVM_TSC_RATIO_DEFAULT;
                u64 orig_tsc_ratio = def_tsc_ratio;
                u64 my_hsave = per_cpu(airlock_hsave_pa, cpu);

                rdmsrq(MSR_EFER, orig_efer);
                rdmsrq(MSR_VM_HSAVE_PA, orig_hsave);
                if (cpu_feature_enabled(X86_FEATURE_TSCRATEMSR)) {
                    rdmsrq(MSR_AMD64_TSC_RATIO, orig_tsc_ratio);
                    if (unlikely(orig_tsc_ratio != def_tsc_ratio))
                        airlock_svm_write_tsc_ratio(def_tsc_ratio);
                }

                /*
                 * Flush this ASID when the vCPU migrated pCPUs, another vCPU owns
                 * the ASID slot on this pCPU, or KVM also holds an HSAVE area.
                 */
                if (*last_pcpu != cpu || *asid_owner != vcpu_uid ||
                    (orig_hsave != 0 && orig_hsave != my_hsave)) {
                    *tlb_ctl_ptr = AIRLOCK_TLB_FLUSH_ASID;
                }
                *last_pcpu = cpu;
                *asid_owner = vcpu_uid;

                if (!(orig_efer & EFER_SVME))
                    wrmsrq(MSR_EFER, orig_efer | EFER_SVME);
                if (orig_hsave != my_hsave)
                    wrmsrq(MSR_VM_HSAVE_PA, my_hsave);

                vm_rc = airlock_svm_enter_once(gprs, vmcb_pa, my_vmsave, do_host_vmsave);

                if (unlikely(orig_tsc_ratio != def_tsc_ratio))
                    airlock_svm_write_tsc_ratio(orig_tsc_ratio);
                if (orig_hsave != my_hsave)
                    wrmsrq(MSR_VM_HSAVE_PA, orig_hsave);
                if (!(orig_efer & EFER_SVME))
                    wrmsrq(MSR_EFER, orig_efer);
            }
#endif /* X86_VIRT_ARBITER_API */

            if (likely(vm_rc == 0)) {
                vc->task = current;
                vc->csw = csw;
                if (cpu_feature_enabled(X86_FEATURE_IBPB_EXIT_TO_USER))
                    this_cpu_write(x86_ibpb_exit_to_user, true);
            } else {
                vc->task = NULL;
            }

            /*
             * MSR_IA32_SPEC_CTRL (0x48) is intercepted in Airlock's MSRPM so
             * guests cannot modify it (and KVM restores host SPEC_CTRL on every
             * exit), avoiding an unconditional RDMSR per VM-exit.
             */
            if (unlikely(host_debugctl))
                update_debugctlmsr(host_debugctl);

            if (vm_rc != 0)
                aborted = vm_rc;
        }

        WRITE_ONCE(*on_cpu_slot, U32_MAX);
    }
    local_irq_restore(irq_flags);

    return aborted;
}

/* =========================================================================
 * KVM-Independent Intel VT-x (`VMX` + `EPT`) Per-Slice Guest Entry
 * ========================================================================= */

#define AIRLOCK_MSR_IA32_FEATURE_CONTROL    0x0000003aU
#define AIRLOCK_MSR_IA32_VMX_BASIC          0x00000480U
#define AIRLOCK_MSR_IA32_VMX_CR0_FIXED0     0x00000486U
#define AIRLOCK_MSR_IA32_VMX_CR0_FIXED1     0x00000487U
#define AIRLOCK_MSR_IA32_VMX_CR4_FIXED0     0x00000488U
#define AIRLOCK_MSR_IA32_VMX_CR4_FIXED1     0x00000489U
#define AIRLOCK_MSR_IA32_VMX_EPT_VPID_CAP   0x0000048cU

#define AIRLOCK_VMCS_VPID                   0x0000UL
#define AIRLOCK_VMCS_GUEST_ES_SEL           0x0800UL
#define AIRLOCK_VMCS_GUEST_CS_SEL           0x0802UL
#define AIRLOCK_VMCS_GUEST_SS_SEL           0x0804UL
#define AIRLOCK_VMCS_GUEST_DS_SEL           0x0806UL
#define AIRLOCK_VMCS_GUEST_FS_SEL           0x0808UL
#define AIRLOCK_VMCS_GUEST_GS_SEL           0x080aUL
#define AIRLOCK_VMCS_GUEST_LDTR_SEL         0x080cUL
#define AIRLOCK_VMCS_GUEST_TR_SEL           0x080eUL
#define AIRLOCK_VMCS_GUEST_INTR_STATUS      0x0810UL

#define AIRLOCK_VMCS_HOST_ES_SEL            0x0c00UL
#define AIRLOCK_VMCS_HOST_CS_SEL            0x0c02UL
#define AIRLOCK_VMCS_HOST_SS_SEL            0x0c04UL
#define AIRLOCK_VMCS_HOST_DS_SEL            0x0c06UL
#define AIRLOCK_VMCS_HOST_FS_SEL            0x0c08UL
#define AIRLOCK_VMCS_HOST_GS_SEL            0x0c0aUL
#define AIRLOCK_VMCS_HOST_TR_SEL            0x0c0cUL

#define AIRLOCK_VMCS_MSR_BITMAP             0x2004UL
#define AIRLOCK_VMCS_TSC_OFFSET             0x2010UL
#define AIRLOCK_VMCS_VIRTUAL_APIC_PAGE      0x2012UL
#define AIRLOCK_VMCS_EPT_POINTER            0x201aUL
#define AIRLOCK_VMCS_EOI_EXIT_BITMAP0       0x201cUL
#define AIRLOCK_VMCS_EOI_EXIT_BITMAP1       0x201eUL
#define AIRLOCK_VMCS_EOI_EXIT_BITMAP2       0x2020UL
#define AIRLOCK_VMCS_EOI_EXIT_BITMAP3       0x2022UL
#define AIRLOCK_VMCS_GUEST_PHYS_ADDR        0x2400UL
#define AIRLOCK_VMCS_LINK_POINTER           0x2800UL
#define AIRLOCK_VMCS_GUEST_IA32_PAT         0x2804UL
#define AIRLOCK_VMCS_GUEST_IA32_EFER        0x2806UL
#define AIRLOCK_VMCS_HOST_IA32_PAT          0x2c00UL
#define AIRLOCK_VMCS_HOST_IA32_EFER         0x2c02UL

#define AIRLOCK_VMCS_PIN_BASED_CTLS         0x4000UL
#define AIRLOCK_VMCS_PROC_BASED_CTLS        0x4002UL
#define AIRLOCK_VMCS_EXCEPTION_BITMAP       0x4004UL
#define AIRLOCK_VMCS_PF_EC_MASK             0x4006UL
#define AIRLOCK_VMCS_PF_EC_MATCH            0x4008UL
#define AIRLOCK_VMCS_CR3_TARGET_COUNT       0x400aUL
#define AIRLOCK_VMCS_VM_EXIT_CTLS           0x400cUL
#define AIRLOCK_VMCS_EXIT_MSR_STORE_CNT     0x400eUL
#define AIRLOCK_VMCS_EXIT_MSR_LOAD_CNT      0x4010UL
#define AIRLOCK_VMCS_VM_ENTRY_CTLS          0x4012UL
#define AIRLOCK_VMCS_ENTRY_MSR_LOAD_CNT     0x4014UL
#define AIRLOCK_VMCS_ENTRY_INTR_INFO        0x4016UL
#define AIRLOCK_VMCS_ENTRY_EXC_ERR          0x4018UL
#define AIRLOCK_VMCS_ENTRY_INSN_LEN         0x401aUL
#define AIRLOCK_VMCS_TPR_THRESHOLD          0x401cUL
#define AIRLOCK_VMCS_SECONDARY_CTLS         0x401eUL

#define AIRLOCK_VMCS_VM_INSN_ERR            0x4400UL
#define AIRLOCK_VMCS_EXIT_REASON            0x4402UL
#define AIRLOCK_VMCS_EXIT_INTR_INFO         0x4404UL
#define AIRLOCK_VMCS_EXIT_INTR_ERR          0x4406UL
#define AIRLOCK_VMCS_IDT_VEC_INFO           0x4408UL
#define AIRLOCK_VMCS_IDT_VEC_ERR            0x440aUL
#define AIRLOCK_VMCS_EXIT_INSN_LEN          0x440cUL
#define AIRLOCK_VMCS_EXIT_INSN_INFO         0x440eUL

#define AIRLOCK_VMCS_GUEST_ES_LIMIT         0x4800UL
#define AIRLOCK_VMCS_GUEST_CS_LIMIT         0x4802UL
#define AIRLOCK_VMCS_GUEST_SS_LIMIT         0x4804UL
#define AIRLOCK_VMCS_GUEST_DS_LIMIT         0x4806UL
#define AIRLOCK_VMCS_GUEST_FS_LIMIT         0x4808UL
#define AIRLOCK_VMCS_GUEST_GS_LIMIT         0x480aUL
#define AIRLOCK_VMCS_GUEST_LDTR_LIMIT       0x480cUL
#define AIRLOCK_VMCS_GUEST_TR_LIMIT         0x480eUL
#define AIRLOCK_VMCS_GUEST_GDTR_LIMIT       0x4810UL
#define AIRLOCK_VMCS_GUEST_IDTR_LIMIT       0x4812UL
#define AIRLOCK_VMCS_GUEST_ES_AR            0x4814UL
#define AIRLOCK_VMCS_GUEST_CS_AR            0x4816UL
#define AIRLOCK_VMCS_GUEST_SS_AR            0x4818UL
#define AIRLOCK_VMCS_GUEST_DS_AR            0x481aUL
#define AIRLOCK_VMCS_GUEST_FS_AR            0x481cUL
#define AIRLOCK_VMCS_GUEST_GS_AR            0x481eUL
#define AIRLOCK_VMCS_GUEST_LDTR_AR          0x4820UL
#define AIRLOCK_VMCS_GUEST_TR_AR            0x4822UL
#define AIRLOCK_VMCS_GUEST_INTR_STATE       0x4824UL
#define AIRLOCK_VMCS_GUEST_ACTIVITY_STATE   0x4826UL
#define AIRLOCK_VMCS_GUEST_SYSENTER_CS      0x482aUL
#define AIRLOCK_VMCS_HOST_SYSENTER_CS       0x4c00UL

#define AIRLOCK_VMCS_CR0_GH_MASK            0x6000UL
#define AIRLOCK_VMCS_CR4_GH_MASK            0x6002UL
#define AIRLOCK_VMCS_CR0_READ_SHADOW        0x6004UL
#define AIRLOCK_VMCS_CR4_READ_SHADOW        0x6006UL
#define AIRLOCK_VMCS_EXIT_QUAL              0x6400UL
#define AIRLOCK_VMCS_GUEST_LINEAR_ADDR      0x640aUL
#define AIRLOCK_VMCS_GUEST_CR0              0x6800UL
#define AIRLOCK_VMCS_GUEST_CR3              0x6802UL
#define AIRLOCK_VMCS_GUEST_CR4              0x6804UL
#define AIRLOCK_VMCS_GUEST_ES_BASE          0x6806UL
#define AIRLOCK_VMCS_GUEST_CS_BASE          0x6808UL
#define AIRLOCK_VMCS_GUEST_SS_BASE          0x680aUL
#define AIRLOCK_VMCS_GUEST_DS_BASE          0x680cUL
#define AIRLOCK_VMCS_GUEST_FS_BASE          0x680eUL
#define AIRLOCK_VMCS_GUEST_GS_BASE          0x6810UL
#define AIRLOCK_VMCS_GUEST_LDTR_BASE        0x6812UL
#define AIRLOCK_VMCS_GUEST_TR_BASE          0x6814UL
#define AIRLOCK_VMCS_GUEST_GDTR_BASE        0x6816UL
#define AIRLOCK_VMCS_GUEST_IDTR_BASE        0x6818UL
#define AIRLOCK_VMCS_GUEST_DR7              0x681aUL
#define AIRLOCK_VMCS_GUEST_RSP              0x681cUL
#define AIRLOCK_VMCS_GUEST_RIP              0x681eUL
#define AIRLOCK_VMCS_GUEST_RFLAGS           0x6820UL
#define AIRLOCK_VMCS_GUEST_PENDING_DBG      0x6822UL
#define AIRLOCK_VMCS_GUEST_SYSENTER_ESP     0x6824UL
#define AIRLOCK_VMCS_GUEST_SYSENTER_EIP     0x6826UL

#define AIRLOCK_VMCS_HOST_CR0               0x6c00UL
#define AIRLOCK_VMCS_HOST_CR3               0x6c02UL
#define AIRLOCK_VMCS_HOST_CR4               0x6c04UL
#define AIRLOCK_VMCS_HOST_FS_BASE           0x6c06UL
#define AIRLOCK_VMCS_HOST_GS_BASE           0x6c08UL
#define AIRLOCK_VMCS_HOST_TR_BASE           0x6c0aUL
#define AIRLOCK_VMCS_HOST_GDTR_BASE         0x6c0cUL
#define AIRLOCK_VMCS_HOST_IDTR_BASE         0x6c0eUL
#define AIRLOCK_VMCS_HOST_SYSENTER_ESP      0x6c10UL
#define AIRLOCK_VMCS_HOST_SYSENTER_EIP      0x6c12UL
#define AIRLOCK_VMCS_HOST_RIP               0x6c16UL

#define AIRLOCK_CPU_BASED_INTR_WINDOW       (1U << 2)
#define AIRLOCK_SECONDARY_ENABLE_VPID       (1U << 5)
#define AIRLOCK_VM_ENTRY_IA32E_MODE         (1U << 9)
#define AIRLOCK_EXIT_REASON_EXCEPTION_NMI         0U
#define AIRLOCK_EXIT_REASON_EXTERNAL_INTERRUPT    1U
#define AIRLOCK_EXIT_REASON_INIT_SIGNAL           3U
#define AIRLOCK_EXIT_REASON_INTERRUPT_WINDOW      7U
#define AIRLOCK_EXIT_REASON_CPUID                 10U
#define AIRLOCK_EXIT_REASON_HLT                   12U
#define AIRLOCK_EXIT_REASON_INVD                  13U
#define AIRLOCK_EXIT_REASON_VMCALL                18U
#define AIRLOCK_EXIT_REASON_CR_ACCESS             28U
#define AIRLOCK_EXIT_REASON_IO_INSTRUCTION        30U
#define AIRLOCK_EXIT_REASON_MSR_READ              31U
#define AIRLOCK_EXIT_REASON_MSR_WRITE             32U
#define AIRLOCK_EXIT_REASON_TPR_BELOW_THRESHOLD   43U
#define AIRLOCK_EXIT_REASON_EOI_INDUCED           45U
#define AIRLOCK_EXIT_REASON_EPT_VIOLATION         48U
#define AIRLOCK_EXIT_REASON_EPT_MISCONFIG         49U
#define AIRLOCK_EXIT_REASON_WBINVD                54U
#define AIRLOCK_EXIT_REASON_XSETBV                55U
#define AIRLOCK_EXIT_REASON_APIC_WRITE            56U
#define AIRLOCK_INTR_INFO_NMI_MASK                ((1U << 31) | (0x7U << 8) | 0xffU)
#define AIRLOCK_INTR_INFO_NMI_VAL                 ((1U << 31) | (0x2U << 8) | 2U)

static inline void airlock_vmx_get_cr_gh_masks(u64 *cr0_gh, u64 *cr4_gh)
{
    u64 cr0_f0 = airlock_vmx_cr0_fixed0 & ~(X86_CR0_PE | X86_CR0_PG);
    u64 cr0_f1 = airlock_vmx_cr0_fixed1;
    u64 cr4_f0 = airlock_vmx_cr4_fixed0;
    u64 cr4_f1 = airlock_vmx_cr4_fixed1;

    /* With Unrestricted Guest (`URG=1`), PE and PG are permitted to be 0 in GUEST_CR0. */
    /* Intercept CR0.PG/PE/CD/NW + fixed bits so LME->LMA transitions & UC caching stay exact. */
    *cr0_gh = cr0_f0 | (~cr0_f1) | X86_CR0_PG | X86_CR0_PE | X86_CR0_CD | X86_CR0_NW;
    *cr4_gh = cr4_f0 | (~cr4_f1);
}

#ifndef X86_VIRT_ARBITER_API
static __always_inline int airlock_vmx_on(u64 pa)
{
    int ret = -EFAULT;
    u8 err = 0;

    asm volatile("1: vmxon %[pa]\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : [pa] "m"(pa)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline int airlock_vmx_off(void)
{
    int ret = -EFAULT;

    asm volatile("1: vmxoff\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret)
                 :
                 : "cc", "memory");
    return ret;
}

static __always_inline u64 airlock_vmx_ptrst(void)
{
    u64 pa = ~0ULL;

    asm volatile("1: vmptrst %[pa]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [pa] "+m"(pa)
                 :
                 : "cc", "memory");
    return pa;
}
#endif /* !X86_VIRT_ARBITER_API */

static __always_inline int airlock_vmx_clear(u64 pa)
{
    int ret = -EFAULT;
    u8 err = 0;

    asm volatile("1: vmclear %[pa]\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : [pa] "m"(pa)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline int airlock_vmx_ptrld(u64 pa)
{
    int ret = -EFAULT;
    u8 err = 0;

    asm volatile("1: vmptrld %[pa]\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : [pa] "m"(pa)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline int airlock_vmwrite(unsigned long field, u64 val)
{
    int ret = -EFAULT;
    u8 err = 0;

    asm volatile("1: vmwrite %[val], %[field]\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : [field] "r"(field), [val] "rm"(val)
                 : "cc");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline u64 airlock_vmread(unsigned long field)
{
    u64 val = 0;

    asm volatile("1: vmread %[field], %[val]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [val] "+r"(val)
                 : [field] "r"(field)
                 : "cc");
    return val;
}

#ifdef X86_VIRT_ARBITER_API
static void airlock_release_virt_cpu(void)
{
    airlock_vmx_hoist_flush_this_cpu();
#ifdef CONFIG_USER_RETURN_NOTIFIER
    airlock_uret_drop_this_cpu();
#endif
    this_cpu_write(airlock_current_vmcs_pa, ~0ULL);
    this_cpu_write(airlock_bp_spec_reduce_set, false);
    this_cpu_write(airlock_host_vmsave_cache.task, NULL);
}

static void airlock_vmx_clear_slot_local(struct airlock_vmx_vmcs_slot *slot)
{
    int cpu = raw_smp_processor_id();

    if (READ_ONCE(slot->cpu) != cpu)
        return;

    if (this_cpu_read(airlock_current_vmcs_pa) == slot->vmcs_pa)
        this_cpu_write(airlock_current_vmcs_pa, ~0ULL);

    (void)airlock_vmx_clear(slot->vmcs_pa);
    list_del_init(&slot->cpu_list);
    /* Order list unlink before clearing slot->cpu; pairs with smp_rmb() on link. */
    smp_wmb();
    slot->launched = false;
    slot->entry_intr_may_be_valid = true;
    slot->host_state_cpu = -1;
    slot->cached_host_rsp = 0;
    slot->written_proc_ctls = U32_MAX;
    slot->written_activity_state = U32_MAX;
    slot->written_guest_intr_status = U32_MAX;
    WRITE_ONCE(slot->cpu, -1);
}

static void airlock_vmx_clear_slot_ipi(void *arg)
{
    airlock_vmx_clear_slot_local((struct airlock_vmx_vmcs_slot *)arg);
}

static void airlock_vmx_clear_local_loaded_vmcss(void)
{
    struct airlock_vmx_vmcs_slot *slot, *tmp;

    this_cpu_write(airlock_current_vmcs_pa, ~0ULL);
    list_for_each_entry_safe(slot, tmp, this_cpu_ptr(&airlock_loaded_vmcss), cpu_list)
        airlock_vmx_clear_slot_local(slot);
}

static void airlock_virt_release_this_cpu(void *unused)
{
    (void)unused;
    airlock_vmx_hoist_flush_this_cpu();
#ifdef CONFIG_USER_RETURN_NOTIFIER
    airlock_uret_drop_this_cpu();
#endif
    this_cpu_write(airlock_host_vmsave_cache.task, NULL);
    if (airlock_virt_feat == X86_FEATURE_VMX)
        airlock_vmx_clear_local_loaded_vmcss();

    if (!this_cpu_read(airlock_virt_cpu_ref))
        return;

    x86_virt_release_cpu(&airlock_virt_owner);
    x86_virt_put_ref(airlock_virt_feat);
    this_cpu_write(airlock_virt_cpu_ref, false);
    this_cpu_write(airlock_bp_spec_reduce_set, false);
}

static void airlock_emergency_disable_virt_cpu(void)
{
    struct airlock_vmx_vmcs_slot *slot;

    WRITE_ONCE(airlock_rebooting, true);
    airlock_vmx_hoist_flush_this_cpu();
    if (airlock_virt_feat == X86_FEATURE_VMX) {
        this_cpu_write(airlock_current_vmcs_pa, ~0ULL);
        list_for_each_entry(slot, this_cpu_ptr(&airlock_loaded_vmcss), cpu_list)
            (void)airlock_vmx_clear(slot->vmcs_pa);
    }
    this_cpu_write(airlock_virt_cpu_ref, false);
    this_cpu_write(airlock_bp_spec_reduce_set, false);
    this_cpu_write(airlock_host_vmsave_cache.task, NULL);
}

static void airlock_vmx_detach_slot(struct airlock_vmx_vmcs_slot *slot, bool keep_if_current)
{
    while (READ_ONCE(slot->cpu) >= 0) {
        int cur_cpu = raw_smp_processor_id();
        int old_cpu = READ_ONCE(slot->cpu);

        if (old_cpu < 0)
            break;
        if (keep_if_current && old_cpu == cur_cpu)
            break;
        if (old_cpu == cur_cpu) {
            unsigned long flags;

            local_irq_save(flags);
            if (READ_ONCE(slot->cpu) == raw_smp_processor_id())
                airlock_vmx_clear_slot_local(slot);
            local_irq_restore(flags);
            continue;
        }
        if (cpu_online(old_cpu)) {
            int err = smp_call_function_single(old_cpu, airlock_vmx_clear_slot_ipi, slot, 1);

            if (!err)
                continue;
        }
        if (READ_ONCE(slot->cpu) == old_cpu)
            cpu_relax();
    }
}
#endif /* X86_VIRT_ARBITER_API */

static void __init airlock_init_vmx_caps(void)
{
    if (!boot_cpu_has(X86_FEATURE_VMX))
        return;

    if (rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_BASIC, &airlock_vmx_basic_msr) ||
        rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_EPT_VPID_CAP, &airlock_vmx_ept_vpid_cap) ||
        rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_CR0_FIXED0, &airlock_vmx_cr0_fixed0) ||
        rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_CR0_FIXED1, &airlock_vmx_cr0_fixed1) ||
        rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_CR4_FIXED0, &airlock_vmx_cr4_fixed0) ||
        rdmsrq_safe(AIRLOCK_MSR_IA32_VMX_CR4_FIXED1, &airlock_vmx_cr4_fixed1))
        return;

    airlock_vmx_caps_valid = true;
}

u16 airlock_kapi_vmx_alloc_vpid(void)
{
#ifdef X86_VIRT_ARBITER_API
    int vpid = x86_virt_alloc_vpid();

    return (vpid > 0 && vpid <= U16_MAX) ? (u16)vpid : 0;
#else
    u32 next;

    do {
        next = (u32)atomic_inc_return(&airlock_fallback_vpid) & 0xffffU;
    } while (next == 0);
    return (u16)next;
#endif
}

void airlock_kapi_vmx_free_vpid(u16 vpid)
{
#ifdef X86_VIRT_ARBITER_API
    if (vpid)
        x86_virt_free_vpid((int)vpid);
#else
    (void)vpid;
#endif
}

struct airlock_vmx_vmcs_slot *airlock_kapi_vmx_vmcs_alloc(u64 vmcs_pa, void *vmcs_va)
{
    u64 wasm_saved = airlock_wasm_sleep_begin();
    struct airlock_vmx_vmcs_slot *slot = kzalloc(sizeof(*slot), GFP_KERNEL);

    airlock_wasm_sleep_end(wasm_saved);
    if (!slot)
        return NULL;

    slot->vmcs_pa = vmcs_pa;
    slot->vmcs_va = vmcs_va;
    INIT_LIST_HEAD(&slot->cpu_list);
    slot->cpu = -1;
    slot->host_state_cpu = -1;
    slot->written_proc_ctls = U32_MAX;
    slot->written_activity_state = U32_MAX;
    slot->written_guest_intr_status = U32_MAX;
    slot->entry_intr_may_be_valid = true;
    return slot;
}

void airlock_kapi_vmx_prepare_cpu(struct airlock_vmx_vmcs_slot *slot)
{
#ifdef X86_VIRT_ARBITER_API
    if (slot && !in_interrupt())
        airlock_vmx_detach_slot(slot, true);
#else
    (void)slot;
#endif
}

static __always_inline void airlock_vmx_read_seg(unsigned long sel_f,
                                                  unsigned long base_f,
                                                  unsigned long lim_f,
                                                  unsigned long ar_f,
                                                  struct airlock_vmx_seg *s)
{
    s->selector = (u16)airlock_vmread(sel_f);
    s->base = airlock_vmread(base_f);
    s->limit = (u32)airlock_vmread(lim_f);
    s->ar = (u32)airlock_vmread(ar_f);
}

static void airlock_vmx_read_fields_loaded(struct airlock_vmx_state *st, u32 need)
{
    if (need & AIRLOCK_VMX_STALE_RIP)
        st->rip = airlock_vmread(AIRLOCK_VMCS_GUEST_RIP);
    if (need & AIRLOCK_VMX_STALE_RSP)
        st->gprs[4] = airlock_vmread(AIRLOCK_VMCS_GUEST_RSP);
    if (need & AIRLOCK_VMX_STALE_RFLAGS)
        st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
    if (need & AIRLOCK_VMX_STALE_INTR_STATE)
        st->interruptibility_state = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
    if (need & AIRLOCK_VMX_STALE_CRS) {
        u64 cr0_gh_mask, cr4_gh_mask;
        u64 hw_cr0 = airlock_vmread(AIRLOCK_VMCS_GUEST_CR0);
        u64 hw_cr4 = airlock_vmread(AIRLOCK_VMCS_GUEST_CR4);

        airlock_vmx_get_cr_gh_masks(&cr0_gh_mask, &cr4_gh_mask);
        st->cr0 = (hw_cr0 & ~cr0_gh_mask) | (st->cr0 & cr0_gh_mask);
        st->cr3 = airlock_vmread(AIRLOCK_VMCS_GUEST_CR3);
        st->cr4 = (hw_cr4 & ~cr4_gh_mask) | (st->cr4 & cr4_gh_mask);
    }
    if (need & AIRLOCK_VMX_STALE_DR7)
        st->dr7 = airlock_vmread(AIRLOCK_VMCS_GUEST_DR7);
    if (need & AIRLOCK_VMX_STALE_SEGS) {
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_CS_SEL, AIRLOCK_VMCS_GUEST_CS_BASE,
                             AIRLOCK_VMCS_GUEST_CS_LIMIT, AIRLOCK_VMCS_GUEST_CS_AR, &st->cs);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_SS_SEL, AIRLOCK_VMCS_GUEST_SS_BASE,
                             AIRLOCK_VMCS_GUEST_SS_LIMIT, AIRLOCK_VMCS_GUEST_SS_AR, &st->ss);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_DS_SEL, AIRLOCK_VMCS_GUEST_DS_BASE,
                             AIRLOCK_VMCS_GUEST_DS_LIMIT, AIRLOCK_VMCS_GUEST_DS_AR, &st->ds);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_ES_SEL, AIRLOCK_VMCS_GUEST_ES_BASE,
                             AIRLOCK_VMCS_GUEST_ES_LIMIT, AIRLOCK_VMCS_GUEST_ES_AR, &st->es);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_FS_SEL, AIRLOCK_VMCS_GUEST_FS_BASE,
                             AIRLOCK_VMCS_GUEST_FS_LIMIT, AIRLOCK_VMCS_GUEST_FS_AR, &st->fs);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_GS_SEL, AIRLOCK_VMCS_GUEST_GS_BASE,
                             AIRLOCK_VMCS_GUEST_GS_LIMIT, AIRLOCK_VMCS_GUEST_GS_AR, &st->gs);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_TR_SEL, AIRLOCK_VMCS_GUEST_TR_BASE,
                             AIRLOCK_VMCS_GUEST_TR_LIMIT, AIRLOCK_VMCS_GUEST_TR_AR, &st->tr);
        airlock_vmx_read_seg(AIRLOCK_VMCS_GUEST_LDTR_SEL, AIRLOCK_VMCS_GUEST_LDTR_BASE,
                             AIRLOCK_VMCS_GUEST_LDTR_LIMIT, AIRLOCK_VMCS_GUEST_LDTR_AR, &st->ldtr);
        need |= AIRLOCK_VMX_STALE_CS_AR;
    } else if (need & AIRLOCK_VMX_STALE_CS_AR) {
        st->cs.ar = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_CS_AR);
    }
    if (need & AIRLOCK_VMX_STALE_DT) {
        st->gdtr_base = airlock_vmread(AIRLOCK_VMCS_GUEST_GDTR_BASE);
        st->gdtr_limit = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_GDTR_LIMIT);
        st->idtr_base = airlock_vmread(AIRLOCK_VMCS_GUEST_IDTR_BASE);
        st->idtr_limit = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_IDTR_LIMIT);
    }
    if (need & AIRLOCK_VMX_STALE_SYSENTER) {
        st->sysenter_cs = airlock_vmread(AIRLOCK_VMCS_GUEST_SYSENTER_CS);
        st->sysenter_esp = airlock_vmread(AIRLOCK_VMCS_GUEST_SYSENTER_ESP);
        st->sysenter_eip = airlock_vmread(AIRLOCK_VMCS_GUEST_SYSENTER_EIP);
    }
    st->vmcs_stale_mask &= ~need;
}

void airlock_kapi_vmx_sync_guest_state(struct airlock_vmx_state *st,
                                       struct airlock_vmx_vmcs_slot *slot,
                                       u32 mask)
{
    u32 need;
    unsigned long flags;

    if (!st || !slot || !slot->initialized)
        return;
    need = st->vmcs_stale_mask & mask;
    if (!need)
        return;

#ifdef X86_VIRT_ARBITER_API
    if (in_interrupt()) {
        local_irq_save(flags);
        need = st->vmcs_stale_mask & mask;
        if (need & AIRLOCK_VMX_STALE_SEGS) {
            struct airlock_vmx_hoist_cpu *h = this_cpu_ptr(&airlock_vmx_hoist_state);

            if (h->active && h->guest_kgs_ptr == &st->kernel_gs_base)
                rdmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
        }
        if (need && !READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting) &&
            this_cpu_read(airlock_virt_cpu_ref) &&
            __this_cpu_read(x86_virt_cpu_owner) == &airlock_virt_owner) {
            int cpu = raw_smp_processor_id();
            int slot_cpu = READ_ONCE(slot->cpu);

            if (slot_cpu == cpu) {
                if (this_cpu_read(airlock_current_vmcs_pa) != slot->vmcs_pa) {
                    if (airlock_vmx_ptrld(slot->vmcs_pa) == 0)
                        this_cpu_write(airlock_current_vmcs_pa, slot->vmcs_pa);
                }
                if (this_cpu_read(airlock_current_vmcs_pa) == slot->vmcs_pa)
                    airlock_vmx_read_fields_loaded(st, need);
            } else if (slot_cpu == -1) {
                if (airlock_vmx_ptrld(slot->vmcs_pa) == 0) {
                    airlock_vmx_read_fields_loaded(st, need);
                    (void)airlock_vmx_clear(slot->vmcs_pa);
                    this_cpu_write(airlock_current_vmcs_pa, ~0ULL);
                }
            }
        }
        local_irq_restore(flags);
        return;
    }

    for (;;) {
        int cpu;
        int slot_cpu;
        bool had_ref;
        bool temp_ref = false;

        airlock_vmx_detach_slot(slot, true);
        preempt_disable();
        cpu = raw_smp_processor_id();
        slot_cpu = READ_ONCE(slot->cpu);
        if (unlikely(slot_cpu >= 0 && slot_cpu != cpu)) {
            preempt_enable();
            continue;
        }
        had_ref = this_cpu_read(airlock_virt_cpu_ref);
        if (!had_ref) {
            if (READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting) ||
                x86_virt_get_ref(X86_FEATURE_VMX) != 0) {
                preempt_enable();
                return;
            }
            temp_ref = true;
        }
        local_irq_save(flags);
        need = st->vmcs_stale_mask & mask;
        if (need & AIRLOCK_VMX_STALE_SEGS) {
            struct airlock_vmx_hoist_cpu *h = this_cpu_ptr(&airlock_vmx_hoist_state);

            if (h->active && h->guest_kgs_ptr == &st->kernel_gs_base)
                rdmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
        }
        if (need && !READ_ONCE(virt_rebooting) && !READ_ONCE(airlock_rebooting)) {
            x86_virt_claim_cpu(&airlock_virt_owner);
            if (slot_cpu == cpu) {
                if (this_cpu_read(airlock_current_vmcs_pa) != slot->vmcs_pa) {
                    if (airlock_vmx_ptrld(slot->vmcs_pa) == 0)
                        this_cpu_write(airlock_current_vmcs_pa, slot->vmcs_pa);
                }
                if (this_cpu_read(airlock_current_vmcs_pa) == slot->vmcs_pa)
                    airlock_vmx_read_fields_loaded(st, need);
            } else {
                if (airlock_vmx_ptrld(slot->vmcs_pa) == 0) {
                    airlock_vmx_read_fields_loaded(st, need);
                    (void)airlock_vmx_clear(slot->vmcs_pa);
                    this_cpu_write(airlock_current_vmcs_pa, ~0ULL);
                }
            }
            if (temp_ref)
                x86_virt_release_cpu(&airlock_virt_owner);
        }
        local_irq_restore(flags);
        if (temp_ref)
            x86_virt_put_ref(X86_FEATURE_VMX);
        preempt_enable();
        return;
    }
#else
    (void)flags;
    (void)need;
#endif
}

void airlock_kapi_vmx_vmcs_destroy(struct airlock_vmx_vmcs_slot *slot)
{
    if (!slot)
        return;
#ifdef X86_VIRT_ARBITER_API
    airlock_vmx_detach_slot(slot, false);
#endif
    kfree(slot);
}

static __always_inline int airlock_invept(u64 eptp)
{
    struct {
        u64 eptp;
        u64 rsvd;
    } desc = { .eptp = eptp, .rsvd = 0 };
    u64 ept_cap = airlock_vmx_ept_vpid_cap;
    unsigned long type;
    int ret = -EFAULT;
    u8 err = 0;

    if (ept_cap & (1ULL << 25))
        type = 1UL; /* single-context */
    else if (ept_cap & (1ULL << 26))
        type = 2UL; /* all-context */
    else
        return 0;

    /* `invept (%rcx), %rax` = 66 0f 38 80 01 */
    asm volatile("1: .byte 0x66, 0x0f, 0x38, 0x80, 0x01\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : "a"(type), "c"(&desc)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline int airlock_invvpid_all(void)
{
    struct {
        u64 vpid;
        u64 gva;
    } desc = { 0, 0 };
    u64 ept_cap = airlock_vmx_ept_vpid_cap;
    unsigned long type = 2UL;
    int ret = -EFAULT;
    u8 err = 0;

    if (!(ept_cap & (1ULL << 42)))
        return 0;
    /* `invvpid (%rcx), %rax` = 66 0f 38 81 01 */
    asm volatile("1: .byte 0x66, 0x0f, 0x38, 0x81, 0x01\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : "a"(type), "c"(&desc)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline int airlock_invvpid_single(u16 vpid)
{
    struct {
        u64 vpid;
        u64 gva;
    } desc = { (u64)vpid, 0 };
    u64 ept_cap = airlock_vmx_ept_vpid_cap;
    unsigned long type = 1UL;
    int ret = -EFAULT;
    u8 err = 0;

    if (!(ept_cap & (1ULL << 41)))
        return airlock_invvpid_all();
    /* `invvpid (%rcx), %rax` = 66 0f 38 81 01 */
    asm volatile("1: .byte 0x66, 0x0f, 0x38, 0x81, 0x01\n\t"
                 "setna %[err]\n\t"
                 "xor %[ret], %[ret]\n\t"
                 "2:\n\t"
                 _ASM_EXTABLE(1b, 2b)
                 : [ret] "+r"(ret), [err] "+rm"(err)
                 : "a"(type), "c"(&desc)
                 : "cc", "memory");
    if (ret)
        return ret;
    return err ? -EIO : 0;
}

static __always_inline unsigned long airlock_read_cr4_raw(void)
{
    unsigned long val;

    asm volatile("mov %%cr4, %0" : "=r"(val) :: "memory");
    return val;
}

#ifndef X86_VIRT_ARBITER_API
static __always_inline void airlock_write_cr4_raw(unsigned long val)
{
    asm volatile("mov %0, %%cr4" :: "r"(val) : "memory");
}

static int airlock_vmx_enter_root_irqoff(u32 cpu, unsigned long *out_orig_cr4,
                                         bool *out_did_vmxon)
{
    struct page *vx_page = per_cpu(airlock_vmxon_page, cpu);
    u64 vx_pa = per_cpu(airlock_vmxon_pa, cpu);
    u64 feat_ctl = 0, cr4_f0 = airlock_vmx_cr4_fixed0, cr4_f1 = airlock_vmx_cr4_fixed1;
    unsigned long orig_cr4, new_cr4;
    int rc;

    if (!vx_page || !vx_pa)
        return -ENOMEM;

    orig_cr4 = airlock_read_cr4_raw();
    *out_orig_cr4 = orig_cr4;
    if (orig_cr4 & X86_CR4_VMXE) {
        /* Host CPU is already in VMX root operation (e.g. `kvm_intel` loaded). */
        *out_did_vmxon = false;
        return 0;
    }

    rdmsrq(AIRLOCK_MSR_IA32_FEATURE_CONTROL, feat_ctl);
    if (!(feat_ctl & 0x1ULL)) {
        feat_ctl |= 0x5ULL; /* LOCKED | ENABLE_VMXON_OUTSIDE_SMX */
        wrmsrq(AIRLOCK_MSR_IA32_FEATURE_CONTROL, feat_ctl);
    } else if (!(feat_ctl & 0x4ULL)) {
        return -EOPNOTSUPP;
    }

    *(u32 *)page_address(vx_page) = (u32)(airlock_vmx_basic_msr & 0x7fffffffULL);

    new_cr4 = ((orig_cr4 | X86_CR4_VMXE | (unsigned long)cr4_f0) & (unsigned long)cr4_f1);
    airlock_write_cr4_raw(new_cr4);

    rc = airlock_vmx_on(vx_pa);
    if (rc != 0) {
        airlock_write_cr4_raw(orig_cr4);
        return rc;
    }
    *out_did_vmxon = true;
    return 0;
}

static __always_inline void airlock_vmx_leave_root_irqoff(unsigned long orig_cr4,
                                                          bool did_vmxon)
{
    if (did_vmxon) {
        (void)airlock_vmx_off();
        airlock_write_cr4_raw(orig_cr4);
    }
}
#endif /* !X86_VIRT_ARBITER_API */

static __always_inline u64 airlock_read_tss_base(const struct desc_ptr *gdt, u16 tr_sel)
{
    const u8 *p;
    u16 off = tr_sel & ~7U;

    if (!gdt->address || (u32)off + 15U > (u32)gdt->size)
        return 0;
    p = (const u8 *)gdt->address + off;
    return ((u64)(*(const u32 *)(p + 8)) << 32) |
           ((u64)p[7] << 24) |
           ((u64)p[4] << 16) |
           (u64)(*(const u16 *)(p + 2));
}

#define AIRLOCK_VMWRITE_OR_RET(field, val)            \
    do {                                              \
        int __rc = airlock_vmwrite((field), (val));   \
        if (unlikely(__rc != 0))                      \
            return __rc;                              \
    } while (0)

static int airlock_vmx_write_host_state(struct airlock_vmx_vmcs_slot *slot, int cpu)
{
    u64 host_cr3 = __read_cr3();
    u64 host_cr4 = airlock_read_cr4_raw();
    struct desc_ptr host_gdt, host_idt;
    u16 tr_sel;
    u64 sysenter_cs = 0, sysenter_esp = 0, sysenter_eip = 0;
    u64 host_pat = 0, host_efer = 0;
    u64 host_fs_base = 0, host_gs_base = 0;

    if (slot && slot->host_state_cpu == cpu) {
        if (unlikely(host_cr3 != slot->cached_host_cr3)) {
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CR3, host_cr3);
            slot->cached_host_cr3 = host_cr3;
        }
        if (unlikely(host_cr4 != slot->cached_host_cr4)) {
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CR4, host_cr4);
            slot->cached_host_cr4 = host_cr4;
        }
        if (unlikely(!(current->flags & PF_KTHREAD))) {
            rdmsrq(MSR_FS_BASE, host_fs_base);
            if (host_fs_base != slot->cached_host_fs_base) {
                AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_FS_BASE, host_fs_base);
                slot->cached_host_fs_base = host_fs_base;
            }
        }
        return 0;
    }

    native_store_gdt(&host_gdt);
    store_idt(&host_idt);
    tr_sel = (u16)native_store_tr();

    rdmsrq(MSR_IA32_SYSENTER_CS, sysenter_cs);
    rdmsrq(MSR_IA32_SYSENTER_ESP, sysenter_esp);
    rdmsrq(MSR_IA32_SYSENTER_EIP, sysenter_eip);
    rdmsrq(MSR_IA32_CR_PAT, host_pat);
    rdmsrq(MSR_EFER, host_efer);
    rdmsrq(MSR_FS_BASE, host_fs_base);
    rdmsrq(MSR_GS_BASE, host_gs_base);

    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CS_SEL, __KERNEL_CS);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_SS_SEL, __KERNEL_DS);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_DS_SEL, 0);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_ES_SEL, 0);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_FS_SEL, 0);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_GS_SEL, 0);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_TR_SEL, tr_sel & ~7U);

    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CR0, read_cr0());
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CR3, host_cr3);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_CR4, host_cr4);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_FS_BASE, host_fs_base);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_GS_BASE, host_gs_base);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_TR_BASE, airlock_read_tss_base(&host_gdt, tr_sel));
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_GDTR_BASE, host_gdt.address);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_IDTR_BASE, host_idt.address);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_SYSENTER_CS, (u32)sysenter_cs);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_SYSENTER_ESP, sysenter_esp);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_SYSENTER_EIP, sysenter_eip);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_IA32_PAT, host_pat);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_IA32_EFER, host_efer);
    AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_HOST_RIP, (unsigned long)airlock_vmx_vmexit_entry);

    if (slot) {
        slot->host_state_cpu = cpu;
        slot->cached_host_cr3 = host_cr3;
        slot->cached_host_cr4 = host_cr4;
        slot->cached_host_fs_base = host_fs_base;
        slot->cached_host_rsp = 0;
    }
    return 0;
}

static __always_inline int airlock_vmx_write_seg(unsigned long sel_f,
                                                 unsigned long base_f,
                                                 unsigned long lim_f,
                                                 unsigned long ar_f,
                                                 const struct airlock_vmx_seg *s)
{
    AIRLOCK_VMWRITE_OR_RET(sel_f, s->selector);
    AIRLOCK_VMWRITE_OR_RET(base_f, s->base);
    AIRLOCK_VMWRITE_OR_RET(lim_f, s->limit);
    AIRLOCK_VMWRITE_OR_RET(ar_f, s->ar);
    return 0;
}

static int airlock_vmx_run_loaded_vmcs(struct airlock_vmx_vmcs_slot *slot, int cpu,
                                       struct airlock_vmx_state *st,
                                       u32 dirty, int launched, bool force_vpid_flush,
                                       u64 cr0_f0, u64 cr0_f1, u64 cr0_gh_mask,
                                       u64 cr4_f0, u64 cr4_f1, u64 cr4_gh_mask,
                                       u32 *out_basic_reason)
{
#ifdef X86_VIRT_ARBITER_API
    bool use_hoist = (slot != NULL && in_interrupt());
    struct airlock_vmx_hoist_cpu *h =
        use_hoist ? this_cpu_ptr(&airlock_vmx_hoist_state) : NULL;
#else
    const bool use_hoist = false;
#endif
    u64 host_star = 0, host_lstar = 0, host_cstar = 0, host_sfmask = 0;
    u64 host_kgs = 0;
    u64 local_host_rsp = 0;
    unsigned long host_cr2;
    unsigned long host_debugctl;
    int rc, enter_rc;

    if (dirty & AIRLOCK_VMX_DIRTY_INIT) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_LINK_POINTER, ~0ULL);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_PIN_BASED_CTLS, st->pin_ctls);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_SECONDARY_CTLS, st->proc2_ctls);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EXCEPTION_BITMAP, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_PF_EC_MASK, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_PF_EC_MATCH, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_CR3_TARGET_COUNT, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_VM_EXIT_CTLS, st->exit_ctls);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EXIT_MSR_STORE_CNT, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EXIT_MSR_LOAD_CNT, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_ENTRY_MSR_LOAD_CNT, 0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_MSR_BITMAP, st->msr_bitmap_pa);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_CR0_GH_MASK, cr0_gh_mask);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_CR4_GH_MASK, cr4_gh_mask);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_PENDING_DBG, 0);
        if (st->proc2_ctls & AIRLOCK_SECONDARY_ENABLE_VPID)
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_VPID, st->vpid);
        if (st->apicv_enabled) {
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_VIRTUAL_APIC_PAGE, st->vapic_page_pa);
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_TPR_THRESHOLD, 0);
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EOI_EXIT_BITMAP0, 0);
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EOI_EXIT_BITMAP1, 0);
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EOI_EXIT_BITMAP2, 0);
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EOI_EXIT_BITMAP3, 0);
        }
    }

    rc = airlock_vmx_write_host_state(slot, cpu);
    if (unlikely(rc != 0))
        return rc;

    if ((dirty & AIRLOCK_VMX_DIRTY_APICV_MODE) && !(dirty & AIRLOCK_VMX_DIRTY_INIT)) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_SECONDARY_CTLS, st->proc2_ctls);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_MSR_BITMAP, st->msr_bitmap_pa);
    }
    if (dirty & AIRLOCK_VMX_DIRTY_EPTP)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_EPT_POINTER, st->eptp);
    if (dirty & AIRLOCK_VMX_DIRTY_TSC_OFFSET)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_TSC_OFFSET, st->tsc_offset);
    if (dirty & AIRLOCK_VMX_DIRTY_RIP)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_RIP, st->rip);
    if (dirty & AIRLOCK_VMX_DIRTY_RFLAGS)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_RFLAGS, st->rflags | 0x2ULL);
    if (dirty & AIRLOCK_VMX_DIRTY_RSP)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_RSP, st->gprs[4]);
    if (dirty & AIRLOCK_VMX_DIRTY_CRS) {
        u64 hw_cr0 = ((st->cr0 & ~(X86_CR0_CD | X86_CR0_NW)) | cr0_f0) & cr0_f1;
        u64 hw_cr4 = (st->cr4 | cr4_f0) & cr4_f1;

        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_CR0_READ_SHADOW, st->cr0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_CR0, hw_cr0);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_CR3, st->cr3);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_CR4_READ_SHADOW, st->cr4);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_CR4, hw_cr4);
    }
    if (dirty & AIRLOCK_VMX_DIRTY_DR7)
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_DR7, st->dr7);
    if (dirty & AIRLOCK_VMX_DIRTY_SEGS) {
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_CS_SEL, AIRLOCK_VMCS_GUEST_CS_BASE,
                                   AIRLOCK_VMCS_GUEST_CS_LIMIT, AIRLOCK_VMCS_GUEST_CS_AR, &st->cs);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_SS_SEL, AIRLOCK_VMCS_GUEST_SS_BASE,
                                   AIRLOCK_VMCS_GUEST_SS_LIMIT, AIRLOCK_VMCS_GUEST_SS_AR, &st->ss);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_DS_SEL, AIRLOCK_VMCS_GUEST_DS_BASE,
                                   AIRLOCK_VMCS_GUEST_DS_LIMIT, AIRLOCK_VMCS_GUEST_DS_AR, &st->ds);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_ES_SEL, AIRLOCK_VMCS_GUEST_ES_BASE,
                                   AIRLOCK_VMCS_GUEST_ES_LIMIT, AIRLOCK_VMCS_GUEST_ES_AR, &st->es);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_FS_SEL, AIRLOCK_VMCS_GUEST_FS_BASE,
                                   AIRLOCK_VMCS_GUEST_FS_LIMIT, AIRLOCK_VMCS_GUEST_FS_AR, &st->fs);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_GS_SEL, AIRLOCK_VMCS_GUEST_GS_BASE,
                                   AIRLOCK_VMCS_GUEST_GS_LIMIT, AIRLOCK_VMCS_GUEST_GS_AR, &st->gs);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_TR_SEL, AIRLOCK_VMCS_GUEST_TR_BASE,
                                   AIRLOCK_VMCS_GUEST_TR_LIMIT, AIRLOCK_VMCS_GUEST_TR_AR, &st->tr);
        if (unlikely(rc != 0)) return rc;
        rc = airlock_vmx_write_seg(AIRLOCK_VMCS_GUEST_LDTR_SEL, AIRLOCK_VMCS_GUEST_LDTR_BASE,
                                   AIRLOCK_VMCS_GUEST_LDTR_LIMIT, AIRLOCK_VMCS_GUEST_LDTR_AR, &st->ldtr);
        if (unlikely(rc != 0)) return rc;
    }
    if (dirty & AIRLOCK_VMX_DIRTY_DT) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_GDTR_BASE, st->gdtr_base);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_GDTR_LIMIT, st->gdtr_limit);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_IDTR_BASE, st->idtr_base);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_IDTR_LIMIT, st->idtr_limit);
    }
    if (dirty & (AIRLOCK_VMX_DIRTY_MSRS | AIRLOCK_VMX_DIRTY_CRS)) {
        u32 entry_ctls = st->entry_ctls_base;

        if (st->efer & EFER_LMA)
            entry_ctls |= AIRLOCK_VM_ENTRY_IA32E_MODE;
        else
            entry_ctls &= ~AIRLOCK_VM_ENTRY_IA32E_MODE;

        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_VM_ENTRY_CTLS, entry_ctls);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_IA32_EFER, st->efer);
    }
    if (dirty & AIRLOCK_VMX_DIRTY_MSRS) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_IA32_PAT, st->pat);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_SYSENTER_CS, (u32)st->sysenter_cs);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_SYSENTER_ESP, st->sysenter_esp);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_SYSENTER_EIP, st->sysenter_eip);
    }
    st->dirty_mask = 0;

    {
        u32 proc_ctls = st->proc_ctls;

        if (st->irq_window_exit)
            proc_ctls |= AIRLOCK_CPU_BASED_INTR_WINDOW;
        else
            proc_ctls &= ~AIRLOCK_CPU_BASED_INTR_WINDOW;
        if (!slot || (dirty & AIRLOCK_VMX_DIRTY_INIT) ||
            proc_ctls != slot->written_proc_ctls) {
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_PROC_BASED_CTLS, proc_ctls);
            if (slot)
                slot->written_proc_ctls = proc_ctls;
        }
    }

    if (!slot || (dirty & (AIRLOCK_VMX_DIRTY_INIT | AIRLOCK_VMX_DIRTY_INTR_STATE)))
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_INTR_STATE, st->interruptibility_state);
    if (!slot || (dirty & AIRLOCK_VMX_DIRTY_INIT) ||
        st->activity_state != slot->written_activity_state) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_ACTIVITY_STATE, st->activity_state);
        if (slot)
            slot->written_activity_state = st->activity_state;
    }
    if (st->entry_intr_info & (1U << 31)) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_ENTRY_INTR_INFO, st->entry_intr_info);
        if (st->entry_intr_info & (1U << 11))
            AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_ENTRY_EXC_ERR, st->entry_exception_err);
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_ENTRY_INSN_LEN, st->entry_insn_len);
        if (slot)
            slot->entry_intr_may_be_valid = true;
    } else if (!slot || (dirty & AIRLOCK_VMX_DIRTY_INIT) || slot->entry_intr_may_be_valid) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_ENTRY_INTR_INFO, 0);
        if (slot)
            slot->entry_intr_may_be_valid = false;
    }
    st->entry_intr_info = 0;

    if (st->apicv_enabled &&
        (!slot || (dirty & AIRLOCK_VMX_DIRTY_INIT) ||
         (u32)st->guest_intr_status != slot->written_guest_intr_status)) {
        AIRLOCK_VMWRITE_OR_RET(AIRLOCK_VMCS_GUEST_INTR_STATUS, st->guest_intr_status);
        if (slot)
            slot->written_guest_intr_status = st->guest_intr_status;
    }

    {
        u64 *vpid_owner = &this_cpu_ptr(&airlock_vmx_vpid_owners)
                               ->owner[st->vpid & (AIRLOCK_TLB_OWNER_SLOTS - 1)];
        bool vpid_enabled = (st->proc2_ctls & AIRLOCK_SECONDARY_ENABLE_VPID) != 0 &&
                            st->vpid != 0;

        if (st->flush_ept) {
            rc = airlock_invept(st->eptp);
            if (unlikely(rc < 0))
                return rc;
            if (vpid_enabled) {
#ifdef X86_VIRT_ARBITER_API
                rc = airlock_invvpid_single(st->vpid);
#else
                rc = airlock_invvpid_all();
#endif
                if (unlikely(rc < 0))
                    return rc;
                *vpid_owner = st->vcpu_uid;
            }
            st->flush_ept = 0;
        } else if (vpid_enabled && (*vpid_owner != st->vcpu_uid || force_vpid_flush)) {
            rc = airlock_invvpid_single(st->vpid);
            if (unlikely(rc < 0))
                return rc;
            *vpid_owner = st->vcpu_uid;
        }
    }

    host_cr2 = read_cr2();
    if (host_cr2 != st->cr2)
        write_cr2(st->cr2);

    host_debugctl = get_debugctlmsr();
    if (unlikely(host_debugctl))
        update_debugctlmsr(0);

#ifdef X86_VIRT_ARBITER_API
    if (use_hoist) {
#ifdef CONFIG_USER_RETURN_NOTIFIER
        airlock_uret_set_guest_irqoff(AIRLOCK_URET_STAR, st->star);
        airlock_uret_set_guest_irqoff(AIRLOCK_URET_LSTAR, st->lstar);
        airlock_uret_set_guest_irqoff(AIRLOCK_URET_CSTAR, st->cstar);
        airlock_uret_set_guest_irqoff(AIRLOCK_URET_SYSCALL_MASK, st->sfmask);
#else
        rdmsrq(MSR_STAR, host_star);
        rdmsrq(MSR_LSTAR, host_lstar);
        rdmsrq(MSR_CSTAR, host_cstar);
        rdmsrq(MSR_SYSCALL_MASK, host_sfmask);
        wrmsrq(MSR_STAR, st->star);
        wrmsrq(MSR_LSTAR, st->lstar);
        wrmsrq(MSR_CSTAR, st->cstar);
        wrmsrq(MSR_SYSCALL_MASK, st->sfmask);
#endif
        if (!h->active) {
            rdmsrq(MSR_KERNEL_GS_BASE, h->host_kgs);
            wrmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
            h->guest_kgs_ptr = &st->kernel_gs_base;
            h->dt_dirty = false;
            h->active = true;
        } else if (unlikely(h->guest_kgs_ptr != &st->kernel_gs_base)) {
            if (h->guest_kgs_ptr)
                rdmsrq(MSR_KERNEL_GS_BASE, *h->guest_kgs_ptr);
            wrmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
            h->guest_kgs_ptr = &st->kernel_gs_base;
        }
    } else
#endif
    {
        rdmsrq(MSR_STAR, host_star);
        rdmsrq(MSR_LSTAR, host_lstar);
        rdmsrq(MSR_CSTAR, host_cstar);
        rdmsrq(MSR_SYSCALL_MASK, host_sfmask);
        rdmsrq(MSR_KERNEL_GS_BASE, host_kgs);
        wrmsrq(MSR_STAR, st->star);
        wrmsrq(MSR_LSTAR, st->lstar);
        wrmsrq(MSR_CSTAR, st->cstar);
        wrmsrq(MSR_SYSCALL_MASK, st->sfmask);
        wrmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
    }

    enter_rc = airlock_vmx_vmenter(st->gprs, launched,
                                   slot ? &slot->cached_host_rsp : &local_host_rsp);

    if (enter_rc == 0 && cpu_feature_enabled(X86_FEATURE_IBPB_ON_VMEXIT))
        wrmsrq(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);

#ifdef X86_VIRT_ARBITER_API
    if (use_hoist) {
        if (likely(enter_rc == 0)) {
            h->dt_dirty = true;
        } else {
            airlock_vmx_hoist_flush_this_cpu();
        }
#ifndef CONFIG_USER_RETURN_NOTIFIER
        wrmsrq(MSR_STAR, host_star);
        wrmsrq(MSR_LSTAR, host_lstar);
        wrmsrq(MSR_CSTAR, host_cstar);
        wrmsrq(MSR_SYSCALL_MASK, host_sfmask);
#endif
    } else
#endif
    {
#ifdef X86_VIRT_ARBITER_API
        invalidate_tss_limit();
#else
        this_cpu_write(__tss_limit_invalid, true);
#endif
        load_fixmap_gdt(raw_smp_processor_id());
        rdmsrq(MSR_KERNEL_GS_BASE, st->kernel_gs_base);
        wrmsrq(MSR_STAR, host_star);
        wrmsrq(MSR_LSTAR, host_lstar);
        wrmsrq(MSR_CSTAR, host_cstar);
        wrmsrq(MSR_SYSCALL_MASK, host_sfmask);
        wrmsrq(MSR_KERNEL_GS_BASE, host_kgs);
    }

    st->cr2 = read_cr2();
    if (st->cr2 != host_cr2)
        write_cr2(host_cr2);

    if (unlikely(host_debugctl))
        update_debugctlmsr(host_debugctl);

    if (enter_rc < 0)
        return enter_rc;
    if (enter_rc != 0) {
        st->vmx_insn_err = (enter_rc == 1) ?
            (u32)airlock_vmread(AIRLOCK_VMCS_VM_INSN_ERR) : 0xffffU;
        st->exit_reason = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_REASON);
        st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
        pr_err("VMX entry failed (rc=%d insn_err=%u exit_reason=0x%x qual=0x%llx rip=0x%llx cr0=0x%llx cr4=0x%llx efer=0x%llx)\n",
               enter_rc, st->vmx_insn_err, st->exit_reason,
               st->exit_qual, st->rip, st->cr0, st->cr4, st->efer);
        return -EIO;
    }

    if (cpu_feature_enabled(X86_FEATURE_IBPB_EXIT_TO_USER))
        this_cpu_write(x86_ibpb_exit_to_user, true);

    st->vmx_insn_err = 0;
    st->exit_reason = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_REASON);
    if (st->exit_reason & (1U << 31)) {
        if (use_hoist)
            airlock_vmx_hoist_flush_this_cpu();
        st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
        pr_err("VMX VM-entry failure reason=0x%x qual=0x%llx rip=0x%llx cr0=0x%llx cr4=0x%llx efer=0x%llx cs_ar=0x%x ss_ar=0x%x tr_ar=0x%x\n",
               st->exit_reason, st->exit_qual, st->rip,
               st->cr0, st->cr4, st->efer,
               st->cs.ar, st->ss.ar, st->tr.ar);
        return -EIO;
    }

    {
        u32 basic_reason = st->exit_reason & 0xffffU;

        if (slot)
            slot->entry_intr_may_be_valid = false;
        *out_basic_reason = basic_reason;
        st->idt_vectoring_info = (u32)airlock_vmread(AIRLOCK_VMCS_IDT_VEC_INFO);
        if (st->idt_vectoring_info & (1U << 31)) {
            st->idt_vectoring_err = (u32)airlock_vmread(AIRLOCK_VMCS_IDT_VEC_ERR);
            st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
        } else {
            st->idt_vectoring_err = 0;
        }
        st->activity_state = 0;
        if (st->apicv_enabled) {
            st->guest_intr_status = (u16)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATUS);
            if (slot)
                slot->written_guest_intr_status = st->guest_intr_status;
        }

        if (slot) {
            u32 stale = AIRLOCK_VMX_STALE_ALL;

            slot->written_activity_state = 0;
            switch (basic_reason) {
            case AIRLOCK_EXIT_REASON_EXTERNAL_INTERRUPT:
                this_cpu_inc(airlock_vmx_exits.extint);
                goto lazy_intr_only;
            case AIRLOCK_EXIT_REASON_TPR_BELOW_THRESHOLD:
            case AIRLOCK_EXIT_REASON_EOI_INDUCED:
            case AIRLOCK_EXIT_REASON_APIC_WRITE:
                this_cpu_inc(airlock_vmx_exits.apicv);
                goto lazy_intr_only;
            case AIRLOCK_EXIT_REASON_INIT_SIGNAL:
            case AIRLOCK_EXIT_REASON_INTERRUPT_WINDOW:
                this_cpu_inc(airlock_vmx_exits.other);
lazy_intr_only:
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    st->interruptibility_state =
                        (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                    stale &= ~(AIRLOCK_VMX_STALE_RFLAGS | AIRLOCK_VMX_STALE_INTR_STATE);
                }
                break;

            case AIRLOCK_EXIT_REASON_EXCEPTION_NMI:
                st->exit_intr_info = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INTR_INFO);
                st->exit_intr_err =
                    ((st->exit_intr_info & ((1U << 31) | (1U << 11))) ==
                     ((1U << 31) | (1U << 11))) ?
                    (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INTR_ERR) : 0;
                if ((st->exit_intr_info & AIRLOCK_INTR_INFO_NMI_MASK) ==
                    AIRLOCK_INTR_INFO_NMI_VAL) {
                    this_cpu_inc(airlock_vmx_exits.nmi);
                } else {
                    this_cpu_inc(airlock_vmx_exits.other);
                    st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
                }
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    st->interruptibility_state =
                        (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                    stale &= ~(AIRLOCK_VMX_STALE_RFLAGS | AIRLOCK_VMX_STALE_INTR_STATE);
                }
                break;

            case AIRLOCK_EXIT_REASON_EPT_VIOLATION:
            case AIRLOCK_EXIT_REASON_EPT_MISCONFIG:
                this_cpu_inc(airlock_vmx_exits.ept);
                st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
                st->guest_phys_addr = airlock_vmread(AIRLOCK_VMCS_GUEST_PHYS_ADDR);
                st->guest_linear_addr = airlock_vmread(AIRLOCK_VMCS_GUEST_LINEAR_ADDR);
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    st->interruptibility_state =
                        (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                    stale &= ~(AIRLOCK_VMX_STALE_RFLAGS | AIRLOCK_VMX_STALE_INTR_STATE);
                }
                break;

            case AIRLOCK_EXIT_REASON_HLT:
                this_cpu_inc(airlock_vmx_exits.hlt);
                goto lazy_insn_rip;
            case AIRLOCK_EXIT_REASON_CPUID:
                this_cpu_inc(airlock_vmx_exits.cpuid);
                goto lazy_insn_rip;
            case AIRLOCK_EXIT_REASON_MSR_READ:
                this_cpu_inc(airlock_vmx_exits.rdmsr);
                goto lazy_insn_rip;
            case AIRLOCK_EXIT_REASON_MSR_WRITE:
                this_cpu_inc(airlock_vmx_exits.wrmsr);
                goto lazy_insn_rip;
            case AIRLOCK_EXIT_REASON_INVD:
            case AIRLOCK_EXIT_REASON_WBINVD:
            case AIRLOCK_EXIT_REASON_VMCALL:
            case AIRLOCK_EXIT_REASON_XSETBV:
                this_cpu_inc(airlock_vmx_exits.other);
lazy_insn_rip:
                st->rip = airlock_vmread(AIRLOCK_VMCS_GUEST_RIP);
                st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
                st->interruptibility_state = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                stale &= ~(AIRLOCK_VMX_STALE_RIP | AIRLOCK_VMX_STALE_INTR_STATE);
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    stale &= ~AIRLOCK_VMX_STALE_RFLAGS;
                }
                break;

            case AIRLOCK_EXIT_REASON_IO_INSTRUCTION:
                this_cpu_inc(airlock_vmx_exits.io);
                st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
                st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
                st->exit_insn_info = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_INFO);
                st->rip = airlock_vmread(AIRLOCK_VMCS_GUEST_RIP);
                st->interruptibility_state = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                stale &= ~(AIRLOCK_VMX_STALE_RIP | AIRLOCK_VMX_STALE_INTR_STATE);
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    stale &= ~AIRLOCK_VMX_STALE_RFLAGS;
                }
                break;

            case AIRLOCK_EXIT_REASON_CR_ACCESS:
                this_cpu_inc(airlock_vmx_exits.cr);
                st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
                st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
                st->rip = airlock_vmread(AIRLOCK_VMCS_GUEST_RIP);
                st->interruptibility_state = (u32)airlock_vmread(AIRLOCK_VMCS_GUEST_INTR_STATE);
                st->cr0 = (airlock_vmread(AIRLOCK_VMCS_GUEST_CR0) & ~cr0_gh_mask) |
                          (st->cr0 & cr0_gh_mask);
                st->cr3 = airlock_vmread(AIRLOCK_VMCS_GUEST_CR3);
                st->cr4 = (airlock_vmread(AIRLOCK_VMCS_GUEST_CR4) & ~cr4_gh_mask) |
                          (st->cr4 & cr4_gh_mask);
                stale &= ~(AIRLOCK_VMX_STALE_RIP | AIRLOCK_VMX_STALE_INTR_STATE |
                           AIRLOCK_VMX_STALE_CRS);
                if (((st->exit_qual >> 8) & 0xfULL) == 4ULL) {
                    st->gprs[4] = airlock_vmread(AIRLOCK_VMCS_GUEST_RSP);
                    stale &= ~AIRLOCK_VMX_STALE_RSP;
                }
                if (!st->apicv_enabled) {
                    st->rflags = airlock_vmread(AIRLOCK_VMCS_GUEST_RFLAGS);
                    stale &= ~AIRLOCK_VMX_STALE_RFLAGS;
                }
                break;

            default:
                this_cpu_inc(airlock_vmx_exits.other);
                st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
                st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
                airlock_vmx_read_fields_loaded(st, AIRLOCK_VMX_STALE_ALL);
                stale = 0;
                break;
            }
            st->vmcs_stale_mask = stale;
        } else {
            st->exit_qual = airlock_vmread(AIRLOCK_VMCS_EXIT_QUAL);
            st->exit_insn_len = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_LEN);
            if (basic_reason == AIRLOCK_EXIT_REASON_EXCEPTION_NMI) {
                st->exit_intr_info = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INTR_INFO);
                st->exit_intr_err =
                    ((st->exit_intr_info & ((1U << 31) | (1U << 11))) ==
                     ((1U << 31) | (1U << 11))) ?
                    (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INTR_ERR) : 0;
                if ((st->exit_intr_info & AIRLOCK_INTR_INFO_NMI_MASK) == AIRLOCK_INTR_INFO_NMI_VAL)
                    this_cpu_inc(airlock_vmx_exits.nmi);
                else
                    this_cpu_inc(airlock_vmx_exits.other);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_EXTERNAL_INTERRUPT) {
                this_cpu_inc(airlock_vmx_exits.extint);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_CPUID) {
                this_cpu_inc(airlock_vmx_exits.cpuid);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_HLT) {
                this_cpu_inc(airlock_vmx_exits.hlt);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_CR_ACCESS) {
                this_cpu_inc(airlock_vmx_exits.cr);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_IO_INSTRUCTION) {
                this_cpu_inc(airlock_vmx_exits.io);
                st->exit_insn_info = (u32)airlock_vmread(AIRLOCK_VMCS_EXIT_INSN_INFO);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_MSR_READ) {
                this_cpu_inc(airlock_vmx_exits.rdmsr);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_MSR_WRITE) {
                this_cpu_inc(airlock_vmx_exits.wrmsr);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_EPT_VIOLATION ||
                       basic_reason == AIRLOCK_EXIT_REASON_EPT_MISCONFIG) {
                this_cpu_inc(airlock_vmx_exits.ept);
                st->guest_phys_addr = airlock_vmread(AIRLOCK_VMCS_GUEST_PHYS_ADDR);
                st->guest_linear_addr = airlock_vmread(AIRLOCK_VMCS_GUEST_LINEAR_ADDR);
            } else if (basic_reason == AIRLOCK_EXIT_REASON_TPR_BELOW_THRESHOLD ||
                       basic_reason == AIRLOCK_EXIT_REASON_EOI_INDUCED ||
                       basic_reason == AIRLOCK_EXIT_REASON_APIC_WRITE) {
                this_cpu_inc(airlock_vmx_exits.apicv);
            } else {
                this_cpu_inc(airlock_vmx_exits.other);
            }
            st->efer = airlock_vmread(AIRLOCK_VMCS_GUEST_IA32_EFER);
            st->pat = airlock_vmread(AIRLOCK_VMCS_GUEST_IA32_PAT);
            airlock_vmx_read_fields_loaded(st, AIRLOCK_VMX_STALE_ALL);
            st->vmcs_stale_mask = 0;
        }
    }
    return 0;
}

#undef AIRLOCK_VMWRITE_OR_RET

int airlock_kapi_vmx_run_slice(struct airlock_vmx_state *st,
                               u64 vmcs_pa, void *vmcs_va,
                               const u32 *kick_flag, u32 *on_cpu_slot,
                               u8 *vmcs_initialized,
                               struct airlock_vmx_vmcs_slot *slot,
                               u64 timer_host_tsc_deadline)
{
    u64 cr0_f0, cr0_f1, cr4_f0, cr4_f1, cr0_gh_mask, cr4_gh_mask;
    unsigned long irq_flags;
    int result = 0;

    if (unlikely(!airlock_vmx_caps_valid))
        return -EOPNOTSUPP;

    cr0_f0 = airlock_vmx_cr0_fixed0 & ~(X86_CR0_PE | X86_CR0_PG);
    cr0_f1 = airlock_vmx_cr0_fixed1;
    cr4_f0 = airlock_vmx_cr4_fixed0;
    cr4_f1 = airlock_vmx_cr4_fixed1;
    airlock_vmx_get_cr_gh_masks(&cr0_gh_mask, &cr4_gh_mask);

#ifdef X86_VIRT_ARBITER_API
    if (unlikely(!slot))
        return -EINVAL;
    (void)vmcs_pa;
    (void)vmcs_va;

retry_cpu:
    {
        int slot_cpu = READ_ONCE(slot->cpu);

        if (unlikely(slot_cpu >= 0 && slot_cpu != raw_smp_processor_id())) {
            if (in_interrupt())
                return 2;
            airlock_vmx_detach_slot(slot, true);
        }
    }

    local_irq_save(irq_flags);
    {
        int cpu = raw_smp_processor_id();
        int cur_slot_cpu = READ_ONCE(slot->cpu);
        bool migrated;
        u32 dirty = st->dirty_mask;
        u32 basic_reason = 0;
        int rc;

        if (unlikely(cur_slot_cpu >= 0 && cur_slot_cpu != cpu)) {
            local_irq_restore(irq_flags);
            if (in_interrupt())
                return 2;
            goto retry_cpu;
        }

        WRITE_ONCE(*on_cpu_slot, (u32)cpu);
        smp_mb();

        if (unlikely(READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting) ||
                     !this_cpu_read(airlock_virt_cpu_ref))) {
            result = -EFAULT;
        } else if (unlikely(__this_cpu_read(x86_virt_cpu_owner) != &airlock_virt_owner)) {
            result = 2;
        } else if (need_resched() || signal_pending(current) || kthread_should_stop() ||
                   READ_ONCE(*kick_flag) != 0) {
            result = 1;
        } else {
            int fast_iter;

            migrated = (cur_slot_cpu != cpu);
            if (!slot->initialized) {
                *(u32 *)slot->vmcs_va = (u32)(airlock_vmx_basic_msr & 0x7fffffffULL);
                rc = airlock_vmx_clear(slot->vmcs_pa);
                if (rc != 0) {
                    result = rc;
                    goto out_done;
                }
                slot->initialized = true;
                slot->launched = false;
                slot->entry_intr_may_be_valid = true;
                if (vmcs_initialized)
                    *vmcs_initialized = 1;
                dirty = AIRLOCK_VMX_DIRTY_ALL;
            }

            if (this_cpu_read(airlock_current_vmcs_pa) != slot->vmcs_pa) {
                rc = airlock_vmx_ptrld(slot->vmcs_pa);
                if (rc != 0) {
                    result = rc;
                    goto out_done;
                }
                this_cpu_write(airlock_current_vmcs_pa, slot->vmcs_pa);
            }

            if (migrated) {
                smp_rmb(); /* pairs with smp_wmb() in clear_slot_local */
                list_add(&slot->cpu_list, this_cpu_ptr(&airlock_loaded_vmcss));
                WRITE_ONCE(slot->cpu, cpu);
            }

            for (fast_iter = 0; fast_iter < 64; fast_iter++) {
                bool is_nmi = false;
                bool can_reenter;

                result = airlock_vmx_run_loaded_vmcs(slot, cpu, st, dirty, slot->launched ? 1 : 0,
                                                     migrated,
                                                     cr0_f0, cr0_f1, cr0_gh_mask,
                                                     cr4_f0, cr4_f1, cr4_gh_mask,
                                                     &basic_reason);
                if (unlikely(result != 0)) {
                    airlock_vmx_clear_slot_local(slot);
                    break;
                }
                slot->launched = true;
                if (basic_reason == AIRLOCK_EXIT_REASON_EXCEPTION_NMI &&
                    (st->exit_intr_info & AIRLOCK_INTR_INFO_NMI_MASK) == AIRLOCK_INTR_INFO_NMI_VAL) {
                    x86_virt_handle_nmi();
                    is_nmi = true;
                    if (unlikely(READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting))) {
                        result = -EFAULT;
                        break;
                    }
                }

                can_reenter =
                    (st->idt_vectoring_info & (1U << 31)) == 0 &&
                    (basic_reason == AIRLOCK_EXIT_REASON_EXTERNAL_INTERRUPT || is_nmi) &&
                    (fast_iter + 1 < 64) &&
                    (timer_host_tsc_deadline == 0 || rdtsc() < timer_host_tsc_deadline);
                if (!can_reenter)
                    break;

                if (basic_reason == AIRLOCK_EXIT_REASON_EXTERNAL_INTERRUPT) {
                    WRITE_ONCE(*on_cpu_slot, U32_MAX);
                    local_irq_restore(irq_flags);
                    local_irq_save(irq_flags);
                    WRITE_ONCE(*on_cpu_slot, (u32)cpu);
                    smp_mb();
                }

                if (unlikely(READ_ONCE(virt_rebooting) || READ_ONCE(airlock_rebooting))) {
                    result = -EFAULT;
                    break;
                }

                if (unlikely(!this_cpu_read(airlock_virt_cpu_ref) ||
                             __this_cpu_read(x86_virt_cpu_owner) != &airlock_virt_owner ||
                             READ_ONCE(slot->cpu) != cpu ||
                             this_cpu_read(airlock_current_vmcs_pa) != slot->vmcs_pa ||
                             need_resched() || signal_pending(current) || kthread_should_stop() ||
                             READ_ONCE(*kick_flag) != 0 ||
                             (timer_host_tsc_deadline != 0 && rdtsc() >= timer_host_tsc_deadline))) {
                    break;
                }

                dirty = st->dirty_mask;
                migrated = false;
            }
        }

out_done:
        WRITE_ONCE(*on_cpu_slot, U32_MAX);
    }
    local_irq_restore(irq_flags);
#else /* !X86_VIRT_ARBITER_API */
    (void)slot;
    (void)timer_host_tsc_deadline;

    local_irq_save(irq_flags);
    {
        u32 cpu = (u32)raw_smp_processor_id();
        unsigned long orig_cr4 = 0;
        bool did_vmxon = false;

        WRITE_ONCE(*on_cpu_slot, cpu);
        smp_mb();

        if (unlikely(READ_ONCE(airlock_rebooting))) {
            result = -EFAULT;
        } else if (need_resched() || signal_pending(current) || kthread_should_stop() ||
                   READ_ONCE(*kick_flag) != 0) {
            result = 1;
        } else {
            result = airlock_vmx_enter_root_irqoff(cpu, &orig_cr4, &did_vmxon);
            if (result == 0) {
                u64 saved_vmcs_pa = did_vmxon ? ~0ULL : airlock_vmx_ptrst();
                u32 dirty = st->dirty_mask;
                u32 basic_reason = 0;
                int rc;

                if (!(*vmcs_initialized)) {
                    *(u32 *)vmcs_va = (u32)(airlock_vmx_basic_msr & 0x7fffffffULL);
                    rc = airlock_vmx_clear(vmcs_pa);
                    if (rc != 0) {
                        result = rc;
                        goto out_restore_saved_vmcs;
                    }
                    *vmcs_initialized = 1;
                    dirty = AIRLOCK_VMX_DIRTY_ALL;
                }

                rc = airlock_vmx_ptrld(vmcs_pa);
                if (rc != 0) {
                    result = rc;
                    goto out_restore_saved_vmcs;
                }

                /* VMCS is always in `clear` state on slice entry, so launched == 0 (`vmlaunch`). */
                result = airlock_vmx_run_loaded_vmcs(NULL, (int)cpu, st, dirty, 0, !did_vmxon,
                                                     cr0_f0, cr0_f1, cr0_gh_mask,
                                                     cr4_f0, cr4_f1, cr4_gh_mask,
                                                     &basic_reason);

                /* Flush VMCS back to RAM (`clear` state) before leaving VMX root / migrating. */
                (void)airlock_vmx_clear(vmcs_pa);
out_restore_saved_vmcs:
                if (!did_vmxon && saved_vmcs_pa != ~0ULL && saved_vmcs_pa != vmcs_pa)
                    (void)airlock_vmx_ptrld(saved_vmcs_pa);
                airlock_vmx_leave_root_irqoff(orig_cr4, did_vmxon);
            }
        }

        WRITE_ONCE(*on_cpu_slot, U32_MAX);
    }
    local_irq_restore(irq_flags);
#endif /* X86_VIRT_ARBITER_API */

    return result;
}

/* =========================================================================
 * W^X Executable `.cwasm` Backing (`vmap` 4 KiB PTEs + `lookup_address`)
 * ========================================================================= */

struct airlock_exec_buf {
    struct page **pages;
    unsigned int nr_pages;
    void *vaddr;
    size_t byte_len;
};

struct airlock_tlb_range {
    unsigned long start;
    unsigned long end;
};

static void airlock_flush_tlb_range_cpu(void *info)
{
    const struct airlock_tlb_range *r = (const struct airlock_tlb_range *)info;
    unsigned long addr;

    for (addr = r->start; addr < r->end; addr += PAGE_SIZE)
        asm volatile("invlpg (%0)" :: "r"(addr) : "memory");
}

static int airlock_exec_alloc_common(const void *ksrc,
                                     const void __user *usrc,
                                     struct file *fsrc,
                                     size_t byte_len,
                                     struct airlock_exec_buf **out_buf,
                                     void **out_ro_ptr)
{
    struct airlock_exec_buf *buf;
    unsigned int nr_pages, i;
    size_t rem;
    loff_t pos = 0;
    int err = -EFAULT;

    if (!out_buf || !out_ro_ptr || (!ksrc && !usrc && !fsrc))
        return -EINVAL;
    if (!byte_len || byte_len > (16UL << 20))
        return -EINVAL;

    nr_pages = (unsigned int)(PAGE_ALIGN(byte_len) >> PAGE_SHIFT);
    buf = kzalloc(sizeof(*buf), GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    buf->pages = kvmalloc_array(nr_pages, sizeof(struct page *), GFP_KERNEL | __GFP_ZERO);
    if (!buf->pages) {
        kfree(buf);
        return -ENOMEM;
    }
    buf->nr_pages = nr_pages;
    buf->byte_len = byte_len;

    rem = byte_len;
    for (i = 0; i < nr_pages; i++) {
        size_t chunk = min_t(size_t, rem, PAGE_SIZE);
        void *kpage;

        buf->pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!buf->pages[i]) {
            err = -ENOMEM;
            goto err_free;
        }
        if (chunk) {
            kpage = page_address(buf->pages[i]);
            if (ksrc) {
                memcpy(kpage, (const u8 *)ksrc + ((size_t)i << PAGE_SHIFT), chunk);
            } else if (fsrc) {
                size_t done = 0;

                while (done < chunk) {
                    ssize_t r = kernel_read(fsrc, (u8 *)kpage + done, chunk - done, &pos);

                    if (r < 0) {
                        err = (int)r;
                        goto err_free;
                    }
                    if (r == 0) {
                        err = -EIO;
                        goto err_free;
                    }
                    done += (size_t)r;
                }
            } else if (copy_from_user(kpage,
                                      (const u8 __user *)usrc + ((size_t)i << PAGE_SHIFT),
                                      chunk)) {
                err = -EFAULT;
                goto err_free;
            }
        }
        rem -= chunk;
    }

    buf->vaddr = vmap(buf->pages, nr_pages, VM_MAP, PAGE_KERNEL_RO);
    if (!buf->vaddr) {
        err = -ENOMEM;
        goto err_free;
    }

    *out_buf = buf;
    *out_ro_ptr = buf->vaddr;
    return 0;

err_free:
    for (i = 0; i < nr_pages; i++) {
        if (buf->pages[i])
            __free_page(buf->pages[i]);
    }
    kvfree(buf->pages);
    kfree(buf);
    return err;
}

int airlock_kapi_exec_alloc_from_user(const void __user *uptr, size_t byte_len,
                                      struct airlock_exec_buf **out_buf,
                                      void **out_ro_ptr)
{
    return airlock_exec_alloc_common(NULL, uptr, NULL, byte_len, out_buf, out_ro_ptr);
}

int airlock_kapi_exec_alloc_from_kernel(const void *src, size_t byte_len,
                                        struct airlock_exec_buf **out_buf,
                                        void **out_ro_ptr)
{
    return airlock_exec_alloc_common(src, NULL, NULL, byte_len, out_buf, out_ro_ptr);
}

int airlock_kapi_exec_alloc_from_file(struct file *file, size_t byte_len,
                                      struct airlock_exec_buf **out_buf,
                                      void **out_ro_ptr)
{
    return airlock_exec_alloc_common(NULL, NULL, file, byte_len, out_buf, out_ro_ptr);
}

int airlock_kapi_copy_from_user(void *dst, u64 uaddr, size_t len)
{
    if (!len)
        return 0;
    if (!dst || !uaddr)
        return -EINVAL;
    if (uaddr > (u64)ULONG_MAX || len > (size_t)(ULONG_MAX - (unsigned long)uaddr))
        return -EINVAL;
    if (copy_from_user(dst, (const void __user *)(uintptr_t)uaddr, len))
        return -EFAULT;
    return 0;
}

static DEFINE_MUTEX(airlock_cwasm_cache_mutex);

void airlock_kapi_cwasm_cache_lock(void)
{
    mutex_lock(&airlock_cwasm_cache_mutex);
}

void airlock_kapi_cwasm_cache_unlock(void)
{
    mutex_unlock(&airlock_cwasm_cache_mutex);
}

int airlock_kapi_exec_set_rx(struct airlock_exec_buf *buf, size_t offset,
                             size_t len, bool executable)
{
    size_t start_off, end_off, off;
    struct airlock_tlb_range range;

    if (!buf || !len)
        return 0;
    if (offset > buf->byte_len || len > buf->byte_len - offset)
        return -EINVAL;

    start_off = offset & PAGE_MASK;
    end_off = PAGE_ALIGN(offset + len);

    for (off = start_off; off < end_off; off += PAGE_SIZE) {
        unsigned long va = (unsigned long)buf->vaddr + off;
        unsigned int level = 0;
        pte_t *ptep = lookup_address(va, &level);
        unsigned long pfn;
        pgprot_t prot;

        if (!ptep || level != PG_LEVEL_4K)
            return -EFAULT;

        pfn = pte_pfn(*ptep);
        prot = executable ? PAGE_KERNEL_ROX : PAGE_KERNEL_RO;
        set_pte_atomic(ptep, pfn_pte(pfn, prot));
    }

    range.start = (unsigned long)buf->vaddr + start_off;
    range.end   = (unsigned long)buf->vaddr + end_off;
    on_each_cpu(airlock_flush_tlb_range_cpu, &range, 1);
    return 0;
}

void airlock_kapi_exec_free(struct airlock_exec_buf *buf)
{
    unsigned int i;

    if (!buf)
        return;
    if (buf->vaddr) {
        airlock_kapi_exec_set_rx(buf, 0, (size_t)buf->nr_pages << PAGE_SHIFT, false);
        vunmap(buf->vaddr);
    }
    for (i = 0; i < buf->nr_pages; i++) {
        if (buf->pages[i])
            __free_page(buf->pages[i]);
    }
    kvfree(buf->pages);
    kfree(buf);
}

/* =========================================================================
 * Kernel CET IBT (`MSR_IA32_S_CET`) Guard Around Cranelift `.cwasm` Calls
 * ========================================================================= */

static atomic64_t airlock_wasm_ibt_guarded_calls = ATOMIC64_INIT(0);

#ifdef CONFIG_X86_KERNEL_IBT
static DEFINE_PER_CPU(u64, airlock_wasm_cet_state);
#endif

u64 airlock_kapi_wasm_call_enter(void)
{
#ifdef CONFIG_X86_KERNEL_IBT
    if (cpu_feature_enabled(X86_FEATURE_IBT)) {
        u64 cet = 0;
        u64 state;

        preempt_disable();
        rdmsrq(MSR_IA32_S_CET, cet);
        if (cet & CET_ENDBR_EN) {
            wrmsrq(MSR_IA32_S_CET, cet & ~CET_ENDBR_EN);
            atomic64_inc(&airlock_wasm_ibt_guarded_calls);
        }
        state = cet | (1ULL << 63);
        this_cpu_write(airlock_wasm_cet_state, state);
        return state;
    }
#endif
    return 0;
}

void airlock_kapi_wasm_call_exit(u64 saved_cet)
{
#ifdef CONFIG_X86_KERNEL_IBT
    if (saved_cet & (1ULL << 63)) {
        u64 orig = saved_cet & ~(1ULL << 63);

        this_cpu_write(airlock_wasm_cet_state, 0);
        if (orig & CET_ENDBR_EN)
            wrmsrq(MSR_IA32_S_CET, orig);
        preempt_enable();
    }
#else
    (void)saved_cet;
#endif
}

static u64 airlock_wasm_sleep_begin(void)
{
#ifdef CONFIG_X86_KERNEL_IBT
    if (cpu_feature_enabled(X86_FEATURE_IBT) && !in_interrupt()) {
        u64 saved = this_cpu_read(airlock_wasm_cet_state);

        if (saved & (1ULL << 63)) {
            airlock_kapi_wasm_call_exit(saved);
            return saved;
        }
    }
#endif
    return 0;
}

static void airlock_wasm_sleep_end(u64 saved)
{
#ifdef CONFIG_X86_KERNEL_IBT
    if (saved & (1ULL << 63))
        (void)airlock_kapi_wasm_call_enter();
#else
    (void)saved;
#endif
}

/* =========================================================================
 * Real Linux Mutexes & Spinlocks with Per-Class Lockdep Keys
 * ========================================================================= */

#ifdef CONFIG_LOCKDEP
static struct lock_class_key airlock_lock_keys[AIRLOCK_LOCK_CLASS_MAX];
#endif

struct airlock_mutex {
    struct mutex m;
};

struct airlock_mutex *airlock_kapi_mutex_alloc(u32 lock_class, const char *name)
{
    struct airlock_mutex *m;
    u64 wasm_saved;

    if (lock_class >= AIRLOCK_LOCK_CLASS_MAX)
        return NULL;
    wasm_saved = airlock_wasm_sleep_begin();
    m = kzalloc(sizeof(*m), GFP_KERNEL);
    airlock_wasm_sleep_end(wasm_saved);
    if (!m)
        return NULL;
    mutex_init(&m->m);
#ifdef CONFIG_LOCKDEP
    if (name)
        lockdep_set_class_and_name(&m->m, &airlock_lock_keys[lock_class], name);
#else
    (void)name;
#endif
    return m;
}

u64 airlock_kapi_mutex_lock(struct airlock_mutex *m)
{
    u64 wasm_saved = airlock_wasm_sleep_begin();

    mutex_lock(&m->m);
    return wasm_saved;
}

void airlock_kapi_mutex_unlock(struct airlock_mutex *m, u64 wasm_saved)
{
    mutex_unlock(&m->m);
    airlock_wasm_sleep_end(wasm_saved);
}

void airlock_kapi_mutex_free(struct airlock_mutex *m)
{
    if (m) {
        mutex_destroy(&m->m);
        kfree(m);
    }
}

struct airlock_spinlock {
    spinlock_t s;
};

struct airlock_spinlock *airlock_kapi_spin_alloc(u32 lock_class, const char *name)
{
    struct airlock_spinlock *s;
    u64 wasm_saved;

    if (lock_class >= AIRLOCK_LOCK_CLASS_MAX)
        return NULL;
    wasm_saved = airlock_wasm_sleep_begin();
    s = kzalloc(sizeof(*s), GFP_KERNEL);
    airlock_wasm_sleep_end(wasm_saved);
    if (!s)
        return NULL;
    spin_lock_init(&s->s);
#ifdef CONFIG_LOCKDEP
    if (name)
        lockdep_set_class_and_name(&s->s, &airlock_lock_keys[lock_class], name);
#else
    (void)name;
#endif
    return s;
}

void airlock_kapi_spin_lock(struct airlock_spinlock *s)
{
    spin_lock(&s->s);
}

void airlock_kapi_spin_unlock(struct airlock_spinlock *s)
{
    spin_unlock(&s->s);
}

u64 airlock_kapi_spin_lock_irqsave(struct airlock_spinlock *s)
{
    unsigned long flags;

    spin_lock_irqsave(&s->s, flags);
    return (u64)flags;
}

void airlock_kapi_spin_unlock_irqrestore(struct airlock_spinlock *s, u64 flags)
{
    spin_unlock_irqrestore(&s->s, (unsigned long)flags);
}

void airlock_kapi_spin_free(struct airlock_spinlock *s)
{
    kfree(s);
}

/* =========================================================================
 * Pinned & Lazy Demand-Paged User Memory
 * ========================================================================= */

#define AIRLOCK_2M_ORDER (PMD_SHIFT - PAGE_SHIFT)
#define AIRLOCK_2M_PAGES (1UL << AIRLOCK_2M_ORDER)
#define AIRLOCK_2M_MASK  ((1ULL << PMD_SHIFT) - 1ULL)

static atomic64_t airlock_stage2_faults_2m = ATOMIC64_INIT(0);
static atomic64_t airlock_stage2_faults_4k = ATOMIC64_INIT(0);
static atomic64_t airlock_cwasm_cache_hits = ATOMIC64_INIT(0);
static atomic64_t airlock_cwasm_cache_misses = ATOMIC64_INIT(0);
static atomic64_t airlock_linmem_committed_pages = ATOMIC64_INIT(0);

static int airlock_atomic64_param_get(char *buf, const struct kernel_param *kp)
{
    const atomic64_t *val = (const atomic64_t *)kp->arg;

    return sprintf(buf, "%lld\n", (long long)atomic64_read(val));
}

static const struct kernel_param_ops airlock_atomic64_param_ops = {
    .get = airlock_atomic64_param_get,
};

static int airlock_linmem_kib_param_get(char *buf, const struct kernel_param *kp)
{
    (void)kp;
    return sprintf(buf, "%lld\n",
                   (long long)(atomic64_read(&airlock_linmem_committed_pages) *
                               (long long)(PAGE_SIZE / 1024)));
}

static const struct kernel_param_ops airlock_linmem_kib_param_ops = {
    .get = airlock_linmem_kib_param_get,
};

static u64 airlock_sum_percpu_u64(const u64 __percpu *pcpu)
{
    u64 total = 0;
    int cpu;

    for_each_possible_cpu(cpu)
        total += READ_ONCE(*per_cpu_ptr(pcpu, cpu));
    return total;
}

enum airlock_percpu_stat_id {
    AIRLOCK_STAT_FPU_LAZY_HITS = 0,
    AIRLOCK_STAT_FPU_LAZY_MISSES,
    AIRLOCK_STAT_HALT_POLL_HITS,
    AIRLOCK_STAT_HALT_POLL_MISSES,
};

static int airlock_percpu_u64_param_get(char *buf, const struct kernel_param *kp)
{
    u64 total = 0;

    switch ((unsigned long)kp->arg) {
    case AIRLOCK_STAT_FPU_LAZY_HITS:
        total = airlock_sum_percpu_u64(&airlock_fpu_lazy_hits);
        break;
    case AIRLOCK_STAT_FPU_LAZY_MISSES:
        total = airlock_sum_percpu_u64(&airlock_fpu_lazy_misses);
        break;
    case AIRLOCK_STAT_HALT_POLL_HITS:
        total = airlock_sum_percpu_u64(&airlock_halt_poll_hits);
        break;
    case AIRLOCK_STAT_HALT_POLL_MISSES:
        total = airlock_sum_percpu_u64(&airlock_halt_poll_misses);
        break;
    default:
        break;
    }
    return sprintf(buf, "%llu\n", (unsigned long long)total);
}

static const struct kernel_param_ops airlock_percpu_u64_param_ops = {
    .get = airlock_percpu_u64_param_get,
};

static int airlock_vmx_exit_stats_param_get(char *buf, const struct kernel_param *kp)
{
    struct airlock_vmx_exit_stats sum = {};
    int cpu;

    (void)kp;
    for_each_possible_cpu(cpu) {
        const struct airlock_vmx_exit_stats *s = per_cpu_ptr(&airlock_vmx_exits, cpu);

        sum.extint += READ_ONCE(s->extint);
        sum.nmi += READ_ONCE(s->nmi);
        sum.cpuid += READ_ONCE(s->cpuid);
        sum.hlt += READ_ONCE(s->hlt);
        sum.cr += READ_ONCE(s->cr);
        sum.io += READ_ONCE(s->io);
        sum.rdmsr += READ_ONCE(s->rdmsr);
        sum.wrmsr += READ_ONCE(s->wrmsr);
        sum.ept += READ_ONCE(s->ept);
        sum.apicv += READ_ONCE(s->apicv);
        sum.other += READ_ONCE(s->other);
    }
    return sprintf(buf,
                   "extint=%llu nmi=%llu cpuid=%llu hlt=%llu cr=%llu io=%llu rdmsr=%llu wrmsr=%llu ept=%llu apicv=%llu other=%llu\n",
                   (unsigned long long)sum.extint,
                   (unsigned long long)sum.nmi,
                   (unsigned long long)sum.cpuid,
                   (unsigned long long)sum.hlt,
                   (unsigned long long)sum.cr,
                   (unsigned long long)sum.io,
                   (unsigned long long)sum.rdmsr,
                   (unsigned long long)sum.wrmsr,
                   (unsigned long long)sum.ept,
                   (unsigned long long)sum.apicv,
                   (unsigned long long)sum.other);
}

static const struct kernel_param_ops airlock_vmx_exit_stats_param_ops = {
    .get = airlock_vmx_exit_stats_param_get,
};

module_param_cb(vmx_exit_stats, &airlock_vmx_exit_stats_param_ops, NULL, 0444);
MODULE_PARM_DESC(vmx_exit_stats, "Per-reason VMX VM-exit counters");

module_param_cb(stage2_faults_2m, &airlock_atomic64_param_ops,
                &airlock_stage2_faults_2m, 0444);
MODULE_PARM_DESC(stage2_faults_2m, "Number of 2 MiB Stage-2 demand faults handled");

module_param_cb(stage2_faults_4k, &airlock_atomic64_param_ops,
                &airlock_stage2_faults_4k, 0444);
MODULE_PARM_DESC(stage2_faults_4k, "Number of 4 KiB Stage-2 demand faults handled");

module_param_cb(cwasm_cache_hits, &airlock_atomic64_param_ops,
                &airlock_cwasm_cache_hits, 0444);
MODULE_PARM_DESC(cwasm_cache_hits, "Number of .cwasm cache hits");

module_param_cb(cwasm_cache_misses, &airlock_atomic64_param_ops,
                &airlock_cwasm_cache_misses, 0444);
MODULE_PARM_DESC(cwasm_cache_misses, "Number of .cwasm cache misses");

module_param_cb(wasm_ibt_guarded_calls, &airlock_atomic64_param_ops,
                &airlock_wasm_ibt_guarded_calls, 0444);
MODULE_PARM_DESC(wasm_ibt_guarded_calls,
                 "Number of .cwasm calls requiring CET-IBT MSR_IA32_S_CET toggling");

module_param_cb(linmem_committed_kib, &airlock_linmem_kib_param_ops, NULL, 0444);
MODULE_PARM_DESC(linmem_committed_kib,
                 "Committed physical KiB across active Wasm linear memories");

module_param_cb(fpu_lazy_hits, &airlock_percpu_u64_param_ops,
                (void *)AIRLOCK_STAT_FPU_LAZY_HITS, 0444);
MODULE_PARM_DESC(fpu_lazy_hits,
                 "Number of guest FPU sessions resumed without XRSTOR");

module_param_cb(fpu_lazy_misses, &airlock_percpu_u64_param_ops,
                (void *)AIRLOCK_STAT_FPU_LAZY_MISSES, 0444);
MODULE_PARM_DESC(fpu_lazy_misses,
                 "Number of guest FPU sessions requiring XRSTOR");

module_param_cb(halt_poll_hits, &airlock_percpu_u64_param_ops,
                (void *)AIRLOCK_STAT_HALT_POLL_HITS, 0444);
MODULE_PARM_DESC(halt_poll_hits,
                 "Number of HLT exits woken cleanly during halt polling");

module_param_cb(halt_poll_misses, &airlock_percpu_u64_param_ops,
                (void *)AIRLOCK_STAT_HALT_POLL_MISSES, 0444);
MODULE_PARM_DESC(halt_poll_misses,
                 "Number of HLT exits that missed polling and slept");

void airlock_kapi_inc_stage2_fault(bool is_2m)
{
    if (is_2m)
        atomic64_inc(&airlock_stage2_faults_2m);
    else
        atomic64_inc(&airlock_stage2_faults_4k);
}

void airlock_kapi_inc_cwasm_cache(bool hit)
{
    if (hit)
        atomic64_inc(&airlock_cwasm_cache_hits);
    else
        atomic64_inc(&airlock_cwasm_cache_misses);
}

/* =========================================================================
 * Grow-on-Demand Wasm Linear Memory (`vmap` VA Reservation + `ZERO_PAGE`)
 * ========================================================================= */

struct airlock_linmem {
    struct page **pages;
    void *vaddr;
    unsigned int cap_pages;
    unsigned int committed_pages;
};

static int airlock_linmem_map_rw_range(struct airlock_linmem *mem,
                                       unsigned int start_page,
                                       unsigned int end_page)
{
    unsigned int i, j;

    for (i = start_page; i < end_page; i++) {
        unsigned long va = (unsigned long)mem->vaddr + ((unsigned long)i << PAGE_SHIFT);
        unsigned int level = 0;
        pte_t *ptep = lookup_address(va, &level);

        if (!ptep || level != PG_LEVEL_4K) {
            struct page *zero = ZERO_PAGE(0);
            struct airlock_tlb_range rollback_range = {
                .start = (unsigned long)mem->vaddr + ((unsigned long)start_page << PAGE_SHIFT),
                .end = va,
            };

            for (j = start_page; j < i; j++) {
                unsigned long rva = (unsigned long)mem->vaddr + ((unsigned long)j << PAGE_SHIFT);
                unsigned int rlevel = 0;
                pte_t *rptep = lookup_address(rva, &rlevel);

                if (rptep && rlevel == PG_LEVEL_4K)
                    set_pte_atomic(rptep, pfn_pte(page_to_pfn(zero), PAGE_KERNEL_RO));
            }
            if (rollback_range.end > rollback_range.start)
                on_each_cpu(airlock_flush_tlb_range_cpu, &rollback_range, 1);
            return -EFAULT;
        }
        set_pte_atomic(ptep, pfn_pte(page_to_pfn(mem->pages[i]), PAGE_KERNEL));
    }
    return 0;
}

int airlock_kapi_linmem_alloc(size_t initial_bytes, size_t max_bytes,
                              struct airlock_linmem **out_mem, void **out_va)
{
    struct airlock_linmem *mem;
    struct page **tmp_pages;
    struct page *zero;
    unsigned int init_pages, cap_pages, i;
    struct airlock_tlb_range range;
    int err;

    if (!out_mem || !out_va)
        return -EINVAL;
    if (!initial_bytes || max_bytes < initial_bytes)
        return -EINVAL;
    if ((initial_bytes & ~PAGE_MASK) || (max_bytes & ~PAGE_MASK))
        return -EINVAL;
    if (max_bytes > (64UL << 20))
        return -EINVAL;

    init_pages = (unsigned int)(initial_bytes >> PAGE_SHIFT);
    cap_pages = (unsigned int)(max_bytes >> PAGE_SHIFT);

    mem = kzalloc(sizeof(*mem), GFP_KERNEL);
    if (!mem)
        return -ENOMEM;

    mem->pages = kvcalloc(cap_pages, sizeof(struct page *), GFP_KERNEL);
    if (!mem->pages) {
        kfree(mem);
        return -ENOMEM;
    }

    tmp_pages = kvmalloc_array(cap_pages, sizeof(struct page *), GFP_KERNEL);
    if (!tmp_pages) {
        kvfree(mem->pages);
        kfree(mem);
        return -ENOMEM;
    }

    zero = ZERO_PAGE(0);
    for (i = 0; i < init_pages; i++) {
        mem->pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
        if (!mem->pages[i]) {
            err = -ENOMEM;
            goto err_free_tmp;
        }
        tmp_pages[i] = mem->pages[i];
    }
    for (; i < cap_pages; i++)
        tmp_pages[i] = zero;

    mem->vaddr = vmap(tmp_pages, cap_pages, VM_MAP, PAGE_KERNEL_RO);
    kvfree(tmp_pages);
    tmp_pages = NULL;
    if (!mem->vaddr) {
        err = -ENOMEM;
        goto err_free_pages;
    }

    err = airlock_linmem_map_rw_range(mem, 0, init_pages);
    if (err)
        goto err_vunmap;

    range.start = (unsigned long)mem->vaddr;
    range.end = (unsigned long)mem->vaddr + initial_bytes;
    airlock_flush_tlb_range_cpu(&range);

    mem->cap_pages = cap_pages;
    mem->committed_pages = init_pages;
    atomic64_add((long long)init_pages, &airlock_linmem_committed_pages);

    *out_mem = mem;
    *out_va = mem->vaddr;
    return 0;

err_vunmap:
    vunmap(mem->vaddr);
err_free_tmp:
    kvfree(tmp_pages);
err_free_pages:
    for (i = 0; i < init_pages; i++) {
        if (mem->pages[i])
            __free_page(mem->pages[i]);
    }
    kvfree(mem->pages);
    kfree(mem);
    return err;
}

int airlock_kapi_linmem_grow(struct airlock_linmem *mem, size_t new_bytes)
{
    unsigned long new_pages_ul;
    unsigned int old_pages, new_pages, i, j;
    struct airlock_tlb_range range;
    u64 wasm_saved;
    int err;

    if (!mem || (new_bytes & ~PAGE_MASK))
        return -EINVAL;
    new_pages_ul = new_bytes >> PAGE_SHIFT;
    if (new_pages_ul > mem->cap_pages)
        return -ENOMEM;
    new_pages = (unsigned int)new_pages_ul;
    if (new_pages <= mem->committed_pages)
        return 0;

    old_pages = mem->committed_pages;
    wasm_saved = airlock_wasm_sleep_begin();

    for (i = old_pages; i < new_pages; i++) {
        if (airlock_task_aborting()) {
            err = -EINTR;
            goto err_free_new_pages;
        }
        mem->pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO | __GFP_RETRY_MAYFAIL);
        if (!mem->pages[i]) {
            err = -ENOMEM;
            goto err_free_new_pages;
        }
    }

    err = airlock_linmem_map_rw_range(mem, old_pages, new_pages);
    if (err) {
err_free_new_pages:
        for (j = old_pages; j < i; j++) {
            __free_page(mem->pages[j]);
            mem->pages[j] = NULL;
        }
        airlock_wasm_sleep_end(wasm_saved);
        return err;
    }

    range.start = (unsigned long)mem->vaddr + ((unsigned long)old_pages << PAGE_SHIFT);
    range.end = (unsigned long)mem->vaddr + ((unsigned long)new_pages << PAGE_SHIFT);
    on_each_cpu(airlock_flush_tlb_range_cpu, &range, 1);

    mem->committed_pages = new_pages;
    atomic64_add((long long)(new_pages - old_pages), &airlock_linmem_committed_pages);
    airlock_wasm_sleep_end(wasm_saved);
    return 0;
}

void airlock_kapi_linmem_free(struct airlock_linmem *mem)
{
    unsigned int i;

    if (!mem)
        return;
    if (mem->vaddr)
        vunmap(mem->vaddr);
    if (mem->pages) {
        for (i = 0; i < mem->committed_pages; i++) {
            if (mem->pages[i])
                __free_page(mem->pages[i]);
        }
        kvfree(mem->pages);
    }
    atomic64_sub((long long)mem->committed_pages, &airlock_linmem_committed_pages);
    kfree(mem);
}

struct airlock_pinned_mem {
    struct page **pages;
    unsigned long nr_pages;
    bool writable;
    bool lazy;
    void *kva;
    u64 uaddr;
    struct mutex fault_lock;
    struct file *shmem_file;
    pgoff_t shmem_base_pgoff;
    bool marked_unevictable;
    struct mm_struct *mm;
};

int airlock_kapi_pin_user_mem(u64 uaddr, u64 byte_len, bool writable, bool map_kva,
                              struct airlock_pinned_mem **out_mem, void **out_kva)
{
    struct airlock_pinned_mem *mem;
    unsigned long nr_pages, byte_aligned, pinned = 0;
    unsigned int gup_flags = FOLL_LONGTERM | (writable ? FOLL_WRITE : 0);

    if (!out_mem || (uaddr & ~PAGE_MASK) || !byte_len || !current->mm)
        return -EINVAL;
    if (byte_len > U64_MAX - (PAGE_SIZE - 1))
        return -EINVAL;

    nr_pages = (unsigned long)(PAGE_ALIGN(byte_len) >> PAGE_SHIFT);
    if (!nr_pages || nr_pages > (ULONG_MAX >> PAGE_SHIFT))
        return -EINVAL;
    byte_aligned = nr_pages << PAGE_SHIFT;
    if (uaddr > (u64)ULONG_MAX || byte_aligned > ULONG_MAX - (unsigned long)uaddr)
        return -EINVAL;
    if (map_kva && nr_pages > UINT_MAX)
        return -EINVAL;
    if (!access_ok((const void __user *)(unsigned long)uaddr, byte_aligned))
        return -EFAULT;

    mem = kzalloc(sizeof(*mem), GFP_KERNEL);
    if (!mem)
        return -ENOMEM;

    mem->pages = kvmalloc_array(nr_pages, sizeof(struct page *), GFP_KERNEL | __GFP_ZERO);
    if (!mem->pages) {
        kfree(mem);
        return -ENOMEM;
    }
    mem->nr_pages = nr_pages;
    mem->writable = writable;

    while (pinned < nr_pages) {
        int chunk = (int)min_t(unsigned long, nr_pages - pinned, 16384UL);
        int ret = pin_user_pages_fast((unsigned long)uaddr + (pinned << PAGE_SHIFT),
                                      chunk, gup_flags, mem->pages + pinned);
        if (ret <= 0) {
            if (pinned)
                unpin_user_pages_dirty_lock(mem->pages, pinned, false);
            kvfree(mem->pages);
            kfree(mem);
            return ret < 0 ? ret : -EFAULT;
        }
        pinned += (unsigned long)ret;
    }

    if (map_kva) {
        mem->kva = vmap(mem->pages, (unsigned int)nr_pages, VM_MAP,
                        writable ? PAGE_KERNEL : PAGE_KERNEL_RO);
        if (!mem->kva) {
            unpin_user_pages_dirty_lock(mem->pages, nr_pages, false);
            kvfree(mem->pages);
            kfree(mem);
            return -ENOMEM;
        }
    }

    *out_mem = mem;
    if (out_kva)
        *out_kva = mem->kva;
    return 0;
}

int airlock_kapi_lazy_user_mem(u64 uaddr, u64 byte_len, bool writable,
                               struct airlock_pinned_mem **out_mem)
{
    struct airlock_pinned_mem *mem;
    struct vm_area_struct *vma;
    unsigned long nr_pages, byte_aligned;
    unsigned long end;
    bool have_shmem = false;

    if (!out_mem || (uaddr & ~PAGE_MASK) || !byte_len || !current->mm)
        return -EINVAL;
    if (byte_len > U64_MAX - (PAGE_SIZE - 1))
        return -EINVAL;

    nr_pages = (unsigned long)(PAGE_ALIGN(byte_len) >> PAGE_SHIFT);
    if (!nr_pages || nr_pages > (ULONG_MAX >> PAGE_SHIFT))
        return -EINVAL;
    byte_aligned = nr_pages << PAGE_SHIFT;
    if (uaddr > (u64)ULONG_MAX || byte_aligned > ULONG_MAX - (unsigned long)uaddr)
        return -EINVAL;
    if (!access_ok((const void __user *)(unsigned long)uaddr, byte_aligned))
        return -EFAULT;
    end = (unsigned long)uaddr + byte_aligned;

    /* Reject unmapped base addresses before committing `nr_pages` pointer storage. */
    mmap_read_lock(current->mm);
    vma = find_vma(current->mm, (unsigned long)uaddr);
    if (!vma || vma->vm_start > (unsigned long)uaddr) {
        mmap_read_unlock(current->mm);
        return -EFAULT;
    }
    mmap_read_unlock(current->mm);

    mem = kzalloc(sizeof(*mem), GFP_KERNEL);
    if (!mem)
        return -ENOMEM;

    mem->pages = kvcalloc(nr_pages, sizeof(struct page *), GFP_KERNEL);
    if (!mem->pages) {
        kfree(mem);
        return -ENOMEM;
    }

    mem->nr_pages = nr_pages;
    mem->writable = writable;
    mem->lazy = true;
    mem->uaddr = uaddr;
    mutex_init(&mem->fault_lock);

    mmap_read_lock(current->mm);
    vma = find_vma(current->mm, (unsigned long)uaddr);
    if (!vma || vma->vm_start > (unsigned long)uaddr) {
        mmap_read_unlock(current->mm);
        mutex_destroy(&mem->fault_lock);
        kvfree(mem->pages);
        kfree(mem);
        return -EFAULT;
    }

    if (vma->vm_end >= end && vma->vm_file && (vma->vm_flags & VM_SHARED) &&
        shmem_mapping(vma->vm_file->f_mapping) &&
        (!writable || (vma->vm_flags & VM_WRITE))) {
        u64 base_pgoff_u64 = (u64)vma->vm_pgoff +
                             (((u64)(unsigned long)uaddr - (u64)vma->vm_start) >> PAGE_SHIFT);

        if (base_pgoff_u64 <= (u64)(LLONG_MAX >> PAGE_SHIFT) &&
            nr_pages <= (unsigned long)((LLONG_MAX >> PAGE_SHIFT) - base_pgoff_u64)) {
            loff_t req_end = (loff_t)((base_pgoff_u64 + (u64)nr_pages) << PAGE_SHIFT);

            if (i_size_read(file_inode(vma->vm_file)) >= req_end) {
                struct address_space *mapping = vma->vm_file->f_mapping;

                mem->shmem_file = get_file(vma->vm_file);
                mem->shmem_base_pgoff = (pgoff_t)base_pgoff_u64;
                if (!mapping_unevictable(mapping)) {
                    mapping_set_unevictable(mapping);
                    mem->marked_unevictable = true;
                }
                have_shmem = true;
            }
        }
    }
    mmap_read_unlock(current->mm);

    if (!have_shmem) {
        mem->mm = get_task_mm(current);
        if (!mem->mm) {
            mutex_destroy(&mem->fault_lock);
            kvfree(mem->pages);
            kfree(mem);
            return -EINVAL;
        }
    }

    *out_mem = mem;
    return 0;
}

u64 airlock_kapi_pinned_num_pages(const struct airlock_pinned_mem *mem)
{
    return mem ? (u64)mem->nr_pages : 0;
}

u64 airlock_kapi_pinned_page_phys(const struct airlock_pinned_mem *mem, u64 page_idx)
{
    struct page *p;

    if (!mem || page_idx >= mem->nr_pages)
        return 0;
    p = smp_load_acquire(&mem->pages[page_idx]);
    return p ? page_to_phys(p) : 0;
}

static struct page *airlock_fault_one_page(struct airlock_pinned_mem *mem,
                                           unsigned long page_idx)
{
    struct page *p = smp_load_acquire(&mem->pages[page_idx]);

    if (likely(p))
        return p;
    if (airlock_task_aborting())
        return ERR_PTR(-EINTR);

    if (mem->shmem_file) {
        struct address_space *mapping = mem->shmem_file->f_mapping;
        pgoff_t file_pgoff = mem->shmem_base_pgoff + page_idx;
        struct folio *folio;
        unsigned long nr, filled = 0;
        pgoff_t f_start, f_end, mem_start, mem_end, ov_start, ov_end, fi;

        folio = shmem_read_folio_gfp(mapping, file_pgoff,
                                     mapping_gfp_mask(mapping) | __GFP_RETRY_MAYFAIL);
        if (IS_ERR(folio))
            return ERR_CAST(folio);

        nr = folio_nr_pages(folio);
        f_start = folio->index;
        f_end = f_start + nr;
        mem_start = mem->shmem_base_pgoff;
        mem_end = mem_start + mem->nr_pages;
        ov_start = max(f_start, mem_start);
        ov_end = min(f_end, mem_end);

        if (ov_start >= ov_end || file_pgoff < ov_start || file_pgoff >= ov_end) {
            folio_put(folio);
            return ERR_PTR(-EFAULT);
        }
        if (PageHWPoison(folio_page(folio, file_pgoff - f_start))) {
            folio_put(folio);
            return ERR_PTR(-EIO);
        }

        mutex_lock(&mem->fault_lock);
        for (fi = ov_start; fi < ov_end; fi++) {
            if (!mem->pages[fi - mem_start])
                filled++;
        }
        if (filled == 0) {
            p = smp_load_acquire(&mem->pages[page_idx]);
            mutex_unlock(&mem->fault_lock);
            folio_put(folio);
            return p;
        }
        if (filled > 1)
            folio_ref_add(folio, (int)(filled - 1));

        /*
         * Publish slots in strict forward order so slot `base_idx + 511` of any
         * aligned 2 MiB sub-block is always stored after `base_idx .. base_idx + 510`.
         */
        for (fi = ov_start; fi < ov_end; fi++) {
            unsigned long dst_idx = fi - mem_start;

            if (!mem->pages[dst_idx])
                smp_store_release(&mem->pages[dst_idx],
                                  folio_page(folio, fi - f_start));
        }
        p = mem->pages[page_idx];
        mutex_unlock(&mem->fault_lock);
        return p;
    } else {
        struct page *existing;
        int locked = 1;
        long ret;

        mmap_read_lock(mem->mm);
        ret = pin_user_pages_remote(mem->mm,
                                    (unsigned long)mem->uaddr + (page_idx << PAGE_SHIFT),
                                    1,
                                    FOLL_LONGTERM | (mem->writable ? FOLL_WRITE : 0),
                                    &p, &locked);
        if (locked)
            mmap_read_unlock(mem->mm);
        if (ret != 1)
            return ERR_PTR(ret < 0 ? (int)ret : -EFAULT);

        mutex_lock(&mem->fault_lock);
        existing = mem->pages[page_idx];
        if (existing) {
            mutex_unlock(&mem->fault_lock);
            unpin_user_page(p);
            return existing;
        }
        smp_store_release(&mem->pages[page_idx], p);
        mutex_unlock(&mem->fault_lock);
        return p;
    }
}

static bool airlock_check_2m_block(const struct airlock_pinned_mem *mem,
                                   unsigned long base_idx,
                                   struct page *p,
                                   u64 *out_base_phys)
{
    struct folio *folio;
    struct page *tail, *head;
    u64 base_phys;

    if (!mem->shmem_file || base_idx + AIRLOCK_2M_PAGES > mem->nr_pages)
        return false;

    folio = page_folio(p);
    if (folio_order(folio) < AIRLOCK_2M_ORDER)
        return false;

    tail = smp_load_acquire(&mem->pages[base_idx + AIRLOCK_2M_PAGES - 1]);
    if (!tail || page_folio(tail) != folio)
        return false;

    head = smp_load_acquire(&mem->pages[base_idx]);
    if (!head || page_folio(head) != folio)
        return false;

    base_phys = (u64)page_to_phys(head);
    if (base_phys & AIRLOCK_2M_MASK)
        return false;
    if ((u64)page_to_phys(tail) !=
        base_phys + ((u64)(AIRLOCK_2M_PAGES - 1) << PAGE_SHIFT))
        return false;

    *out_base_phys = base_phys;
    return true;
}

u64 airlock_kapi_fault_page_phys(struct airlock_pinned_mem *mem, u64 page_idx)
{
    struct page *p;
    u64 wasm_saved;

    if (!mem || page_idx >= mem->nr_pages)
        return 0;

    p = smp_load_acquire(&mem->pages[page_idx]);
    if (likely(p))
        return page_to_phys(p);
    if (!mem->lazy)
        return 0;

    wasm_saved = airlock_wasm_sleep_begin();
    p = airlock_fault_one_page(mem, (unsigned long)page_idx);
    airlock_wasm_sleep_end(wasm_saved);

    return !IS_ERR_OR_NULL(p) ? page_to_phys(p) : 0;
}

int airlock_kapi_fault_page_or_2m_phys(struct airlock_pinned_mem *mem,
                                       unsigned long page_idx,
                                       bool allow_2m,
                                       u64 *out_phys,
                                       bool *out_is_2m)
{
    unsigned long base_idx;
    struct page *p;
    u64 base_phys = 0;
    u64 wasm_saved;

    if (!mem || page_idx >= mem->nr_pages || !out_phys || !out_is_2m)
        return -EINVAL;

    base_idx = page_idx & ~(AIRLOCK_2M_PAGES - 1);

    p = smp_load_acquire(&mem->pages[page_idx]);
    if (p) {
        if (allow_2m) {
            if (airlock_check_2m_block(mem, base_idx, p, &base_phys)) {
                *out_phys = base_phys;
                *out_is_2m = true;
                return 0;
            }
            if (mem->shmem_file &&
                base_idx + AIRLOCK_2M_PAGES <= mem->nr_pages &&
                folio_order(page_folio(p)) >= AIRLOCK_2M_ORDER) {
                wasm_saved = airlock_wasm_sleep_begin();
                mutex_lock(&mem->fault_lock);
                p = smp_load_acquire(&mem->pages[page_idx]);
                if (p && airlock_check_2m_block(mem, base_idx, p, &base_phys)) {
                    mutex_unlock(&mem->fault_lock);
                    airlock_wasm_sleep_end(wasm_saved);
                    *out_phys = base_phys;
                    *out_is_2m = true;
                    return 0;
                }
                mutex_unlock(&mem->fault_lock);
                airlock_wasm_sleep_end(wasm_saved);
            }
        }
        *out_phys = (u64)page_to_phys(p);
        *out_is_2m = false;
        return 0;
    }

    if (!mem->lazy)
        return -EFAULT;

    wasm_saved = airlock_wasm_sleep_begin();
    p = airlock_fault_one_page(mem, page_idx);
    airlock_wasm_sleep_end(wasm_saved);
    if (IS_ERR_OR_NULL(p))
        return p ? (int)PTR_ERR(p) : -EFAULT;
    if (allow_2m && airlock_check_2m_block(mem, base_idx, p, &base_phys)) {
        *out_phys = base_phys;
        *out_is_2m = true;
        return 0;
    }

    *out_phys = (u64)page_to_phys(p);
    *out_is_2m = false;
    return 0;
}

int airlock_kapi_fault_range(struct airlock_pinned_mem *mem, u64 start_page, u64 nr_pages)
{
    u64 i, wasm_saved;
    int ret = 0;

    if (!mem)
        return -EINVAL;
    if (start_page > mem->nr_pages || nr_pages > mem->nr_pages - start_page)
        return -EINVAL;
    if (!mem->lazy || !nr_pages)
        return 0;

    wasm_saved = airlock_wasm_sleep_begin();
    for (i = 0; i < nr_pages; i++) {
        u64 idx = start_page + i;

        if (airlock_task_aborting()) {
            ret = -EINTR;
            break;
        }
        if (!smp_load_acquire(&mem->pages[idx])) {
            struct page *fp = airlock_fault_one_page(mem, (unsigned long)idx);

            if (IS_ERR_OR_NULL(fp)) {
                ret = fp ? (int)PTR_ERR(fp) : -EFAULT;
                break;
            }
        }
        if ((i & 1023ULL) == 1023ULL)
            cond_resched();
    }
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_copy_from_pinned(const struct airlock_pinned_mem *mem, u64 offset,
                                  void *dst, size_t len)
{
    u8 *out = (u8 *)dst;
    u64 max_bytes;

    if (!mem)
        return -EINVAL;
    max_bytes = (u64)mem->nr_pages << PAGE_SHIFT;
    if (offset > max_bytes || len > max_bytes - offset)
        return -EINVAL;

    while (len > 0) {
        u64 pg = offset >> PAGE_SHIFT;
        struct page *p = smp_load_acquire(&mem->pages[pg]);
        size_t pg_off = (size_t)(offset & ~PAGE_MASK);
        size_t chunk = min_t(size_t, len, PAGE_SIZE - pg_off);
        const u8 *src;

        if (!p)
            return -EFAULT;
        src = (const u8 *)page_address(p) + pg_off;
        memcpy(out, src, chunk);
        out += chunk;
        offset += chunk;
        len -= chunk;
    }
    return 0;
}

void airlock_kapi_unpin_user_mem(struct airlock_pinned_mem *mem)
{
    unsigned long i;

    if (!mem)
        return;
    if (mem->kva)
        vunmap(mem->kva);
    if (mem->lazy) {
        if (mem->shmem_file) {
            for (i = 0; i < mem->nr_pages; i++) {
                struct page *p = mem->pages[i];

                if (!p)
                    continue;
                if (mem->writable && !folio_test_dirty(page_folio(p)))
                    set_page_dirty_lock(p);
                put_page(p);
                if ((i & 4095UL) == 4095UL)
                    cond_resched();
            }
            if (mem->marked_unevictable)
                mapping_clear_unevictable(mem->shmem_file->f_mapping);
            fput(mem->shmem_file);
        } else {
            for (i = 0; i < mem->nr_pages; i++) {
                struct page *p = mem->pages[i];

                if (!p)
                    continue;
                unpin_user_pages_dirty_lock(&p, 1, mem->writable);
                if ((i & 4095UL) == 4095UL)
                    cond_resched();
            }
            if (mem->mm)
                mmput(mem->mm);
        }
        mutex_destroy(&mem->fault_lock);
    } else {
        unpin_user_pages_dirty_lock(mem->pages, mem->nr_pages, mem->writable);
    }
    kvfree(mem->pages);
    kfree(mem);
}

int airlock_kapi_file_get(int fd, struct file **out_file, u64 *out_size)
{
    struct file *f;
    loff_t sz;

    if (!out_file || !out_size || fd < 0)
        return -EINVAL;

    f = fget(fd);
    if (!f)
        return -EBADF;

    if (!(f->f_mode & FMODE_READ) || !S_ISREG(file_inode(f)->i_mode)) {
        fput(f);
        return -EINVAL;
    }

    sz = i_size_read(file_inode(f));
    if (sz < 0) {
        fput(f);
        return -EINVAL;
    }

    *out_file = f;
    *out_size = (u64)sz;
    return 0;
}

int airlock_kapi_file_stat(struct file *file, struct airlock_file_id *out_id)
{
    struct inode *inode;
    loff_t sz;

    if (!file || !out_id)
        return -EINVAL;

    inode = file_inode(file);
    sz = i_size_read(inode);
    if (sz < 0)
        return -EINVAL;

    memset(out_id, 0, sizeof(*out_id));
    out_id->sb_ptr = (u64)(uintptr_t)inode->i_sb;
    out_id->ino = (u64)inode->i_ino;
    out_id->size = (u64)sz;
    out_id->ctime_sec = (s64)inode_get_ctime_sec(inode);
    out_id->ctime_nsec = (s64)inode_get_ctime_nsec(inode);
    out_id->mtime_sec = (s64)inode_get_mtime_sec(inode);
    out_id->mtime_nsec = (s64)inode_get_mtime_nsec(inode);
    out_id->i_version = inode_peek_iversion(inode);
    out_id->open_for_write = inode_is_open_for_write(inode) ? 1 : 0;
    return 0;
}

ssize_t airlock_kapi_file_read(struct file *file, u64 offset, void *dst, size_t len)
{
    size_t done = 0;
    loff_t pos;
    u64 wasm_saved;

    if (!file || (!dst && len > 0) || offset > (u64)LLONG_MAX)
        return -EINVAL;
    if (len == 0)
        return 0;

    pos = (loff_t)offset;
    wasm_saved = airlock_wasm_sleep_begin();
    while (done < len) {
        ssize_t r = kernel_read(file, (u8 *)dst + done, len - done, &pos);

        if (r < 0) {
            airlock_wasm_sleep_end(wasm_saved);
            return r;
        }
        if (r == 0)
            break;
        done += (size_t)r;
    }
    airlock_wasm_sleep_end(wasm_saved);
    return (ssize_t)done;
}

void airlock_kapi_file_put(struct file *file)
{
    if (file)
        fput(file);
}

/* =========================================================================
 * Eventfd Doorbells (`c2i` signal & `i2c` poll waitqueue observer)
 * ========================================================================= */

struct airlock_eventfd {
    struct file *file;
    struct eventfd_ctx *ctx;
    wait_queue_entry_t wait;
    wait_queue_head_t *wqh;
    poll_table pt;
    airlock_eventfd_cb_t cb;
    void *opaque;
};

static int airlock_eventfd_wakeup(wait_queue_entry_t *wait, unsigned int mode,
                                  int sync, void *key)
{
    struct airlock_eventfd *efd = container_of(wait, struct airlock_eventfd, wait);
    __poll_t flags = key_to_poll(key);

    (void)mode;
    (void)sync;
    if (flags & EPOLLIN) {
        __u64 cnt = 0;

        eventfd_ctx_do_read(efd->ctx, &cnt);
        if (efd->cb)
            airlock_abi_call_eventfd_cb(efd->cb, efd->opaque);
    }
    return 0;
}

static void airlock_eventfd_ptable_queue(struct file *file,
                                         wait_queue_head_t *wqh,
                                         poll_table *pt)
{
    struct airlock_eventfd *efd = container_of(pt, struct airlock_eventfd, pt);

    (void)file;
    efd->wqh = wqh;
    add_wait_queue(wqh, &efd->wait);
}

int airlock_kapi_eventfd_bind(int fd, airlock_eventfd_cb_t cb, void *opaque,
                              struct airlock_eventfd **out_efd)
{
    struct airlock_eventfd *efd;
    struct file *file;
    struct eventfd_ctx *ctx;
    u64 wasm_saved = airlock_wasm_sleep_begin();
    int ret = 0;

    file = fget(fd);
    if (!file) {
        ret = -EBADF;
        goto out;
    }

    ctx = eventfd_ctx_fileget(file);
    if (IS_ERR(ctx)) {
        fput(file);
        ret = PTR_ERR(ctx);
        goto out;
    }

    efd = kzalloc(sizeof(*efd), GFP_KERNEL);
    if (!efd) {
        eventfd_ctx_put(ctx);
        fput(file);
        ret = -ENOMEM;
        goto out;
    }

    efd->file = file;
    efd->ctx = ctx;
    efd->cb = cb;
    efd->opaque = opaque;

    if (cb) {
        __poll_t events;

        init_waitqueue_func_entry(&efd->wait, airlock_eventfd_wakeup);
        init_poll_funcptr(&efd->pt, airlock_eventfd_ptable_queue);
        events = vfs_poll(file, &efd->pt);
        if (events & EPOLLIN)
            airlock_abi_call_eventfd_cb(cb, opaque);
    }

    *out_efd = efd;
out:
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

void airlock_kapi_eventfd_signal(struct airlock_eventfd *efd)
{
    if (efd && efd->ctx)
        eventfd_signal(efd->ctx);
}

void airlock_kapi_eventfd_unbind(struct airlock_eventfd *efd)
{
    if (!efd)
        return;
    if (efd->wqh) {
        __u64 cnt = 0;

        eventfd_ctx_remove_wait_queue(efd->ctx, &efd->wait, &cnt);
        efd->wqh = NULL;
    }
    eventfd_ctx_put(efd->ctx);
    fput(efd->file);
    kfree(efd);
}

/* =========================================================================
 * IOMMU Domain & PCI Endpoint Passthrough (`virtio-iommu` / AMD-Vi + MSI-X)
 * ========================================================================= */

#define AIRLOCK_VIRTIO_VENDOR_ID         0x1af4
#define AIRLOCK_VIRTIO_IOMMU_DEV_ID      0x1057
#define AIRLOCK_VIRTIO_PCI_CAP_COMMON    1
#define AIRLOCK_VIRTIO_COMMON_STATUS_OFF 0x14
#define AIRLOCK_MAX_MSIX_VECS            64

struct airlock_iommu_ctx {
    struct mutex         lock;
    struct iommu_domain *domain;
    bool                 no_iommu_cache;
};

struct airlock_msix_slot {
    spinlock_t lock;
    uintptr_t  hv_ptr;
    u64        guest_addr;
    u32        guest_data;
    int        linux_irq;
    bool       requested;
    char       irq_name[28];
};

struct airlock_pci_dev {
    struct mutex              lock;
    struct pci_dev           *pdev;
    struct iommu_group       *group;
    struct airlock_iommu_ctx *iommu_ctx;
    uintptr_t                 hv_ptr;
    u16                       bdf;
    bool                      unplugged;
    bool                      pci_enabled;
    bool                      auto_bound;
    bool                      was_pci_stub;
    bool                      orig_had_override;
    void __iomem             *bar_iomap[6];
    u64                       bar_size[6];
    u64                       bar_pio_base[6];
    u8                        bar_kind[6];
    bool                      has_virtio_common;
    u8                        virtio_common_bar;
    u32                       virtio_common_off;
    int                       msix_nvec;
    bool                      msix_allocated;
    struct airlock_msix_slot  msix_slots[AIRLOCK_MAX_MSIX_VECS];
};

/*
 * Global lock order across PCI / IOMMU passthrough helpers:
 *   airlock_pci_bind_lock -> device_lock(&pdev->dev) -> airlock_pci_lock
 *   -> adev->lock -> airlock_iommu_owner_lock -> iommu_group->mutex
 *
 * Linux driver core callbacks (.probe/.remove/.shutdown) enter with
 * device_lock(&pdev->dev) held and must never acquire airlock_pci_bind_lock.
 */
static DEFINE_MUTEX(airlock_pci_bind_lock);
static DEFINE_MUTEX(airlock_pci_lock);
static DEFINE_MUTEX(airlock_iommu_owner_lock);
static LIST_HEAD(airlock_iommu_owners);

struct airlock_iommu_owner_entry {
    struct list_head          node;
    struct iommu_group       *group;
    void                     *owner;
    struct airlock_iommu_ctx *ctx;
    unsigned int              owner_refcnt;
    unsigned int              attach_refcnt;
};

static struct airlock_iommu_owner_entry *
airlock_find_iommu_owner_locked(struct iommu_group *grp)
{
    struct airlock_iommu_owner_entry *entry;

    lockdep_assert_held(&airlock_iommu_owner_lock);
    list_for_each_entry(entry, &airlock_iommu_owners, node) {
        if (entry->group == grp)
            return entry;
    }
    return NULL;
}

static int airlock_iommu_group_open(struct iommu_group *grp,
                                    struct airlock_iommu_ctx *ctx,
                                    uintptr_t hv_ptr,
                                    struct airlock_pci_dev *adev)
{
    void *owner = hv_ptr ? (void *)hv_ptr : (void *)adev;
    struct airlock_iommu_owner_entry *entry;
    int ret = 0;

    mutex_lock(&airlock_iommu_owner_lock);
    entry = airlock_find_iommu_owner_locked(grp);
    if (entry) {
        if (entry->owner != owner) {
            ret = -EPERM;
            goto out_unlock;
        }
        if (entry->attach_refcnt > 0 && entry->ctx != ctx &&
            (!entry->ctx || entry->ctx->domain != ctx->domain)) {
            ret = -EBUSY;
            goto out_unlock;
        }
        if (entry->attach_refcnt == 0) {
            ret = iommu_attach_group(ctx->domain, grp);
            if (ret)
                goto out_unlock;
            if (ctx->domain->ops && ctx->domain->ops->enforce_cache_coherency)
                (void)ctx->domain->ops->enforce_cache_coherency(ctx->domain);
            entry->ctx = ctx;
        }
        entry->owner_refcnt++;
        entry->attach_refcnt++;
        goto out_unlock;
    }

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        ret = -ENOMEM;
        goto out_unlock;
    }

    ret = iommu_group_claim_dma_owner(grp, owner);
    if (ret) {
        kfree(entry);
        goto out_unlock;
    }

    ret = iommu_attach_group(ctx->domain, grp);
    if (ret) {
        iommu_group_release_dma_owner(grp);
        kfree(entry);
        goto out_unlock;
    }
    if (ctx->domain->ops && ctx->domain->ops->enforce_cache_coherency)
        (void)ctx->domain->ops->enforce_cache_coherency(ctx->domain);

    entry->group = grp;
    entry->owner = owner;
    entry->ctx = ctx;
    entry->owner_refcnt = 1;
    entry->attach_refcnt = 1;
    list_add(&entry->node, &airlock_iommu_owners);

out_unlock:
    mutex_unlock(&airlock_iommu_owner_lock);
    return ret;
}

static void airlock_iommu_group_close(struct iommu_group *grp,
                                      struct airlock_iommu_ctx *ctx)
{
    struct airlock_iommu_owner_entry *entry;

    if (!grp)
        return;

    mutex_lock(&airlock_iommu_owner_lock);
    entry = airlock_find_iommu_owner_locked(grp);
    if (!entry)
        goto out_unlock;

    if (ctx && entry->attach_refcnt > 0) {
        entry->attach_refcnt--;
        if (entry->attach_refcnt == 0 && entry->ctx && entry->ctx->domain) {
            iommu_detach_group(entry->ctx->domain, grp);
            entry->ctx = NULL;
        }
    }

    if (entry->owner_refcnt > 0) {
        entry->owner_refcnt--;
        if (entry->owner_refcnt == 0) {
            iommu_group_release_dma_owner(grp);
            list_del(&entry->node);
            kfree(entry);
        }
    }

out_unlock:
    mutex_unlock(&airlock_iommu_owner_lock);
}

static int airlock_iommu_group_switch(struct iommu_group *grp,
                                      struct airlock_iommu_ctx *new_ctx)
{
    struct airlock_iommu_owner_entry *entry;
    struct airlock_iommu_ctx *old_ctx;
    int ret = 0;

    mutex_lock(&airlock_iommu_owner_lock);
    entry = airlock_find_iommu_owner_locked(grp);
    if (!entry) {
        ret = -ENODEV;
        goto out_unlock;
    }
    old_ctx = entry->ctx;
    if (old_ctx == new_ctx)
        goto out_unlock;
    if (entry->attach_refcnt > 1) {
        if (!old_ctx || old_ctx->domain != new_ctx->domain) {
            ret = -EBUSY;
            goto out_unlock;
        }
        goto out_unlock;
    }

    if (old_ctx && old_ctx->domain)
        iommu_detach_group(old_ctx->domain, grp);
    ret = iommu_attach_group(new_ctx->domain, grp);
    if (ret) {
        if (old_ctx && old_ctx->domain)
            (void)iommu_attach_group(old_ctx->domain, grp);
        goto out_unlock;
    }
    if (new_ctx->domain->ops && new_ctx->domain->ops->enforce_cache_coherency)
        (void)new_ctx->domain->ops->enforce_cache_coherency(new_ctx->domain);
    entry->ctx = new_ctx;

out_unlock:
    mutex_unlock(&airlock_iommu_owner_lock);
    return ret;
}

int airlock_kapi_iommu_alloc_for_bdf(u16 bdf, struct airlock_iommu_ctx **out_ctx)
{
    struct pci_dev *pdev;
    struct iommu_group *grp;
    struct iommu_domain *dom;
    struct airlock_iommu_ctx *ctx;
    u64 wasm_saved;
    int ret = 0;

    if (!out_ctx || bdf == 0)
        return -EINVAL;

    wasm_saved = airlock_wasm_sleep_begin();
    pdev = pci_get_domain_bus_and_slot(0, bdf >> 8, bdf & 0xff);
    if (!pdev) {
        ret = -ENODEV;
        goto out;
    }

    grp = iommu_group_get(&pdev->dev);
    if (!grp) {
        pci_dev_put(pdev);
        ret = -EOPNOTSUPP;
        goto out;
    }
    iommu_group_put(grp);

    dom = iommu_paging_domain_alloc(&pdev->dev);
    pci_dev_put(pdev);
    if (IS_ERR(dom)) {
        ret = PTR_ERR(dom);
        goto out;
    }

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        iommu_domain_free(dom);
        ret = -ENOMEM;
        goto out;
    }
    mutex_init(&ctx->lock);
    ctx->domain = dom;
    *out_ctx = ctx;
out:
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_iommu_map(struct airlock_iommu_ctx *ctx, u64 iova, u64 paddr,
                           u64 size, bool readable, bool writable)
{
    int base_prot = 0;
    int prot;
    int ret;
    u64 wasm_saved;

    if (!ctx || !ctx->domain || !size)
        return -EINVAL;
    if (readable)
        base_prot |= IOMMU_READ;
    if (writable)
        base_prot |= IOMMU_WRITE;

    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&ctx->lock);
    prot = ctx->no_iommu_cache ? base_prot : (base_prot | IOMMU_CACHE);
    ret = iommu_map(ctx->domain, (unsigned long)iova, (phys_addr_t)paddr,
                    (size_t)size, prot, GFP_KERNEL);
    if (ret == -EINVAL && !ctx->no_iommu_cache) {
        /* Fallback for IOMMUs without snoop-control (`ecap.SC=0` on older kernels). */
        ret = iommu_map(ctx->domain, (unsigned long)iova, (phys_addr_t)paddr,
                        (size_t)size, base_prot, GFP_KERNEL);
        if (ret == 0)
            ctx->no_iommu_cache = true;
    }
    mutex_unlock(&ctx->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

void airlock_kapi_iommu_unmap(struct airlock_iommu_ctx *ctx, u64 iova, u64 size)
{
    u64 wasm_saved;

    if (!ctx || !ctx->domain || !size)
        return;
    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&ctx->lock);
    iommu_unmap(ctx->domain, (unsigned long)iova, (size_t)size);
    mutex_unlock(&ctx->lock);
    airlock_wasm_sleep_end(wasm_saved);
}

void airlock_kapi_iommu_free(struct airlock_iommu_ctx *ctx)
{
    u64 wasm_saved;

    if (!ctx)
        return;
    wasm_saved = airlock_wasm_sleep_begin();
    if (ctx->domain) {
        iommu_domain_free(ctx->domain);
        ctx->domain = NULL;
    }
    airlock_wasm_sleep_end(wasm_saved);
    mutex_destroy(&ctx->lock);
    kfree(ctx);
}

static irqreturn_t airlock_msix_isr(int irq, void *opaque)
{
    struct airlock_msix_slot *slot = (struct airlock_msix_slot *)opaque;
    unsigned long flags;
    uintptr_t hv_ptr;
    u64 addr;
    u32 data;

    (void)irq;
    spin_lock_irqsave(&slot->lock, flags);
    hv_ptr = slot->hv_ptr;
    addr = slot->guest_addr;
    data = slot->guest_data;
    spin_unlock_irqrestore(&slot->lock, flags);

    if (likely(hv_ptr != 0))
        airlock_abi_rust_on_msix_irq(hv_ptr, addr, data);
    return IRQ_HANDLED;
}

static void airlock_pci_release_msix_locked(struct airlock_pci_dev *adev)
{
    int i;

    if (!adev->msix_allocated)
        return;

    for (i = 0; i < adev->msix_nvec; i++) {
        struct airlock_msix_slot *s = &adev->msix_slots[i];

        if (s->requested) {
            unsigned long flags;

            spin_lock_irqsave(&s->lock, flags);
            s->hv_ptr = 0;
            s->guest_addr = 0;
            s->guest_data = 0;
            spin_unlock_irqrestore(&s->lock, flags);
            free_irq(s->linux_irq, s);
            s->requested = false;
            s->linux_irq = -1;
        }
    }
    pci_free_irq_vectors(adev->pdev);
    adev->msix_allocated = false;
}

static void airlock_pci_probe_virtio_common(struct airlock_pci_dev *adev)
{
    struct pci_dev *pdev = adev->pdev;
    u16 status = 0;
    u8 pos = 0;
    u64 visited = 0;
    int step;

    if (pdev->vendor != AIRLOCK_VIRTIO_VENDOR_ID)
        return;
    if (pci_read_config_word(pdev, PCI_STATUS, &status) || !(status & PCI_STATUS_CAP_LIST))
        return;
    if (pci_read_config_byte(pdev, PCI_CAPABILITY_LIST, &pos))
        return;
    pos &= ~3U;

    for (step = 0; step < 48 && pos >= 0x40; step++) {
        u8 cap_id = 0, next = 0;
        u32 bit = (pos - 0x40) >> 2;

        if (bit < 64) {
            if (visited & (1ULL << bit))
                break;
            visited |= (1ULL << bit);
        }
        if (pci_read_config_byte(pdev, pos, &cap_id) ||
            pci_read_config_byte(pdev, pos + 1, &next))
            break;
        next &= ~3U;

        if (cap_id == PCI_CAP_ID_VNDR) {
            u8 cap_len = 0, cfg_type = 0, c_bar = 0;
            u32 c_off = 0;

            if (!pci_read_config_byte(pdev, pos + 2, &cap_len) &&
                !pci_read_config_byte(pdev, pos + 3, &cfg_type) &&
                cfg_type == AIRLOCK_VIRTIO_PCI_CAP_COMMON && cap_len >= 16 &&
                !pci_read_config_byte(pdev, pos + 4, &c_bar) &&
                !pci_read_config_dword(pdev, pos + 8, &c_off) &&
                c_bar < 6 && adev->bar_iomap[c_bar] &&
                (u64)c_off + AIRLOCK_VIRTIO_COMMON_STATUS_OFF < adev->bar_size[c_bar]) {
                adev->has_virtio_common = true;
                adev->virtio_common_bar = c_bar;
                adev->virtio_common_off = c_off;
                return;
            }
        }
        pos = next;
    }
}

static void airlock_pci_quiesce_hw_locked(struct airlock_pci_dev *adev)
{
    lockdep_assert_held(&adev->lock);
    pci_clear_master(adev->pdev);
    airlock_pci_release_msix_locked(adev);
    pci_intx(adev->pdev, 0);
}

static void airlock_pci_teardown_bars_locked(struct airlock_pci_dev *adev)
{
    int i;

    for (i = 0; i < 6; i++) {
        if (adev->bar_iomap[i]) {
            pci_iounmap(adev->pdev, adev->bar_iomap[i]);
            adev->bar_iomap[i] = NULL;
        }
    }
    if (adev->pci_enabled) {
        pci_disable_device(adev->pdev);
        adev->pci_enabled = false;
    }
}

static void airlock_pci_reset_hw_locked(struct airlock_pci_dev *adev)
{
    u16 cmd = 0;

    device_lock_assert(&adev->pdev->dev);
    lockdep_assert_held(&adev->lock);

    pci_clear_master(adev->pdev);
    airlock_pci_release_msix_locked(adev);

    if (adev->has_virtio_common) {
        void __iomem *status_reg = (u8 __iomem *)adev->bar_iomap[adev->virtio_common_bar] +
                                   adev->virtio_common_off + AIRLOCK_VIRTIO_COMMON_STATUS_OFF;
        int tries;

        iowrite8(0, status_reg);
        for (tries = 0; tries < 100000; tries++) {
            if (ioread8(status_reg) == 0)
                break;
            cpu_relax();
        }
    } else {
        /* Best-effort hardware FLR / PM reset for physical bare-metal PCIe endpoints. */
        (void)pci_reset_function_locked(adev->pdev);
    }

    pci_intx(adev->pdev, 0);
    if (!pci_read_config_word(adev->pdev, PCI_COMMAND, &cmd)) {
        cmd = (cmd & ~PCI_COMMAND_MASTER) |
              PCI_COMMAND_MEMORY | PCI_COMMAND_IO | PCI_COMMAND_INTX_DISABLE;
        pci_write_config_word(adev->pdev, PCI_COMMAND, cmd);
    }
}

static int airlock_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id);
static void airlock_pci_remove(struct pci_dev *pdev);
static void airlock_pci_shutdown(struct pci_dev *pdev);

static struct pci_driver airlock_pci_driver = {
    .name               = "airlock-pci",
    .id_table           = NULL, /* only explicit driver_override binding */
    .probe              = airlock_pci_probe,
    .remove             = airlock_pci_remove,
    .shutdown           = airlock_pci_shutdown,
    .driver_managed_dma = true,
};

static int airlock_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
    (void)id;
    if (device_match_driver_override(&pdev->dev, &airlock_pci_driver.driver) <= 0)
        return -ENODEV;

    mutex_lock(&airlock_pci_lock);
    pci_set_drvdata(pdev, NULL);
    mutex_unlock(&airlock_pci_lock);
    return 0;
}

static void airlock_pci_remove(struct pci_dev *pdev)
{
    struct airlock_pci_dev *adev;

    mutex_lock(&airlock_pci_lock);
    adev = pci_get_drvdata(pdev);
    pci_set_drvdata(pdev, NULL);
    if (adev) {
        mutex_lock(&adev->lock);
        if (!adev->unplugged) {
            adev->unplugged = true;
            airlock_pci_quiesce_hw_locked(adev);
            airlock_pci_teardown_bars_locked(adev);
        }
        mutex_unlock(&adev->lock);
    }
    mutex_unlock(&airlock_pci_lock);
}

static void airlock_pci_shutdown(struct pci_dev *pdev)
{
    struct airlock_pci_dev *adev;

    mutex_lock(&airlock_pci_lock);
    adev = pci_get_drvdata(pdev);
    if (adev) {
        mutex_lock(&adev->lock);
        airlock_pci_quiesce_hw_locked(adev);
        mutex_unlock(&adev->lock);
    } else {
        pci_clear_master(pdev);
        pci_intx(pdev, 0);
    }
    mutex_unlock(&airlock_pci_lock);
}

static void airlock_pci_restore_driver_locked(struct pci_dev *pdev,
                                              bool auto_bound,
                                              bool was_pci_stub,
                                              bool orig_had_override)
{
    bool is_ours;

    lockdep_assert_held(&airlock_pci_bind_lock);
    if (!auto_bound || !pdev)
        return;

    device_lock(&pdev->dev);
    is_ours = (pdev->dev.driver == &airlock_pci_driver.driver);
    device_unlock(&pdev->dev);
    if (!is_ours)
        return;

    /*
     * Set target driver_override before releasing airlock-pci so non-stub
     * drivers (e.g., virtio-pci) cannot bind during the transition back to
     * pci-stub, or clear override so unbound devices stay unbound.
     */
    if (was_pci_stub)
        (void)device_set_driver_override(&pdev->dev, "pci-stub");
    else
        (void)device_set_driver_override(&pdev->dev, "");

    device_release_driver(&pdev->dev);

    if (was_pci_stub && device_is_registered(&pdev->dev)) {
        int ret = device_attach(&pdev->dev);

        if (ret < 0)
            pci_warn(pdev, "failed to reattach pci-stub on close (%d)\n", ret);
        if (!orig_had_override && ret > 0)
            (void)device_set_driver_override(&pdev->dev, "");
    }
}

int airlock_kapi_pci_open(u16 bdf, struct airlock_iommu_ctx *iommu_ctx,
                          uintptr_t hv_ptr,
                          struct airlock_kapi_bar_desc out_bars[6],
                          struct airlock_pci_dev **out_dev)
{
    struct pci_dev *pdev;
    struct iommu_group *grp;
    struct airlock_pci_dev *adev;
    bool auto_bound = false, was_pci_stub = false, orig_had_override = false;
    u64 wasm_saved;
    int ret, i, nvec;

    if (!iommu_ctx || !iommu_ctx->domain || !out_bars || !out_dev || bdf == 0)
        return -EINVAL;

    memset(out_bars, 0, sizeof(struct airlock_kapi_bar_desc) * 6);
    wasm_saved = airlock_wasm_sleep_begin();

    pdev = pci_get_domain_bus_and_slot(0, bdf >> 8, bdf & 0xff);
    if (!pdev) {
        ret = -ENODEV;
        goto out;
    }

    if (pdev->vendor == AIRLOCK_VIRTIO_VENDOR_ID &&
        pdev->device == AIRLOCK_VIRTIO_IOMMU_DEV_ID) {
        pci_dev_put(pdev);
        ret = -EINVAL;
        goto out;
    }

    mutex_lock(&airlock_pci_bind_lock);
    device_lock(&pdev->dev);
    if (pdev->dev.driver == &airlock_pci_driver.driver) {
        auto_bound = false;
        was_pci_stub = false;
    } else if (!pdev->dev.driver) {
        auto_bound = true;
        was_pci_stub = false;
    } else if (strcmp(pdev->dev.driver->name, "pci-stub") == 0) {
        auto_bound = true;
        was_pci_stub = true;
        orig_had_override = device_has_driver_override(&pdev->dev);
    } else {
        pr_err("BDF 0000:%02x:%02x.%u is still bound to active L1 driver '%s'; unbind or bind pci-stub/airlock-pci first\n",
               bdf >> 8, (bdf >> 3) & 0x1f, bdf & 0x7, pdev->dev.driver->name);
        device_unlock(&pdev->dev);
        mutex_unlock(&airlock_pci_bind_lock);
        pci_dev_put(pdev);
        ret = -EBUSY;
        goto out;
    }

    if (auto_bound) {
        device_unlock(&pdev->dev);

        if (was_pci_stub)
            device_release_driver(&pdev->dev);

        ret = device_set_driver_override(&pdev->dev, "airlock-pci");
        if (ret) {
            if (was_pci_stub && device_is_registered(&pdev->dev)) {
                int r2;

                (void)device_set_driver_override(&pdev->dev, "pci-stub");
                r2 = device_attach(&pdev->dev);
                if (!orig_had_override && r2 > 0)
                    (void)device_set_driver_override(&pdev->dev, "");
            }
            mutex_unlock(&airlock_pci_bind_lock);
            pci_dev_put(pdev);
            goto out;
        }

        ret = device_attach(&pdev->dev);
        device_lock(&pdev->dev);
        if (pdev->dev.driver != &airlock_pci_driver.driver) {
            bool has_drv;

            device_unlock(&pdev->dev);
            if (device_match_driver_override(&pdev->dev, &airlock_pci_driver.driver) > 0)
                (void)device_set_driver_override(&pdev->dev, was_pci_stub ? "pci-stub" : "");
            if (was_pci_stub && device_is_registered(&pdev->dev)) {
                device_lock(&pdev->dev);
                has_drv = (pdev->dev.driver != NULL);
                device_unlock(&pdev->dev);
                if (!has_drv) {
                    int r2 = device_attach(&pdev->dev);

                    if (!orig_had_override && r2 > 0)
                        (void)device_set_driver_override(&pdev->dev, "");
                }
            }
            mutex_unlock(&airlock_pci_bind_lock);
            pci_dev_put(pdev);
            ret = (ret < 0) ? ret : -EBUSY;
            goto out;
        }
    }

    mutex_lock(&airlock_pci_lock);
    if (pci_get_drvdata(pdev) != NULL) {
        mutex_unlock(&airlock_pci_lock);
        pr_err("BDF 0000:%02x:%02x.%u is already opened by an active Airlock VM\n",
               bdf >> 8, (bdf >> 3) & 0x1f, bdf & 0x7);
        ret = -EBUSY;
        goto err_unlock_dev;
    }
    mutex_unlock(&airlock_pci_lock);

    grp = iommu_group_get(&pdev->dev);
    if (!grp) {
        pr_err("BDF 0000:%02x:%02x.%u has no IOMMU group; refusing un-isolated passthrough\n",
               bdf >> 8, (bdf >> 3) & 0x1f, bdf & 0x7);
        ret = -EOPNOTSUPP;
        goto err_unlock_dev;
    }

    adev = kzalloc(sizeof(*adev), GFP_KERNEL);
    if (!adev) {
        ret = -ENOMEM;
        goto err_put_grp;
    }
    mutex_init(&adev->lock);
    for (i = 0; i < AIRLOCK_MAX_MSIX_VECS; i++)
        spin_lock_init(&adev->msix_slots[i].lock);
    adev->pdev = pdev;
    adev->group = grp;
    adev->iommu_ctx = iommu_ctx;
    adev->hv_ptr = hv_ptr;
    adev->bdf = bdf;
    adev->auto_bound = auto_bound;
    adev->was_pci_stub = was_pci_stub;
    adev->orig_had_override = orig_had_override;

    ret = airlock_iommu_group_open(grp, iommu_ctx, hv_ptr, adev);
    if (ret) {
        pr_err("BDF 0000:%02x:%02x.%u: IOMMU group ownership/attach failed (%d)\n",
               bdf >> 8, (bdf >> 3) & 0x1f, bdf & 0x7, ret);
        goto err_free_adev;
    }

    ret = pci_enable_device(pdev);
    if (ret)
        goto err_release_iommu;
    adev->pci_enabled = true;

    for (i = 0; i < 6; i++) {
        unsigned long flags = pci_resource_flags(pdev, i);
        resource_size_t start = pci_resource_start(pdev, i);
        resource_size_t len = pci_resource_len(pdev, i);

        if (!len)
            continue;

        if (flags & IORESOURCE_IO) {
            adev->bar_kind[i] = 1;
            adev->bar_pio_base[i] = (u64)start;
            adev->bar_size[i] = (u64)len;
            out_bars[i].phys_start = (u64)start;
            out_bars[i].size = (u64)len;
            out_bars[i].kind = 1;
            out_bars[i].prefetchable = 0;
        } else if (flags & IORESOURCE_MEM) {
            bool is_64 = (flags & IORESOURCE_MEM_64) != 0;
            bool pref = (flags & IORESOURCE_PREFETCH) != 0;

            adev->bar_iomap[i] = pci_iomap(pdev, i, 0);
            if (!adev->bar_iomap[i]) {
                ret = -ENOMEM;
                goto err_unmap_bars;
            }
            adev->bar_kind[i] = is_64 ? 3 : 2;
            adev->bar_size[i] = (u64)len;
            out_bars[i].phys_start = (u64)start;
            out_bars[i].size = (u64)len;
            out_bars[i].kind = adev->bar_kind[i];
            out_bars[i].prefetchable = pref ? 1 : 0;
            if (is_64 && i + 1 < 6)
                i++;
        }
    }

    nvec = pci_msix_vec_count(pdev);
    if (nvec > 0)
        adev->msix_nvec = min_t(int, nvec, AIRLOCK_MAX_MSIX_VECS);

    airlock_pci_probe_virtio_common(adev);
    mutex_lock(&adev->lock);
    airlock_pci_reset_hw_locked(adev);
    mutex_unlock(&adev->lock);

    mutex_lock(&airlock_pci_lock);
    pci_set_drvdata(pdev, adev);
    mutex_unlock(&airlock_pci_lock);

    device_unlock(&pdev->dev);
    mutex_unlock(&airlock_pci_bind_lock);

    pr_info("attached passthrough PCI 0000:%02x:%02x.%u (%04x:%04x, msix_vecs=%d)\n",
            bdf >> 8, (bdf >> 3) & 0x1f, bdf & 0x7,
            pdev->vendor, pdev->device, adev->msix_nvec);
    *out_dev = adev;
    ret = 0;
    goto out;

err_unmap_bars:
    memset(out_bars, 0, sizeof(struct airlock_kapi_bar_desc) * 6);
    airlock_pci_teardown_bars_locked(adev);
err_release_iommu:
    airlock_iommu_group_close(grp, iommu_ctx);
err_free_adev:
    mutex_destroy(&adev->lock);
    kfree(adev);
err_put_grp:
    iommu_group_put(grp);
err_unlock_dev:
    device_unlock(&pdev->dev);
    airlock_pci_restore_driver_locked(pdev, auto_bound, was_pci_stub, orig_had_override);
    mutex_unlock(&airlock_pci_bind_lock);
    pci_dev_put(pdev);
out:
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

void airlock_kapi_pci_close(struct airlock_pci_dev *adev)
{
    struct pci_dev *pdev;
    bool was_unplugged, auto_bound, was_pci_stub, orig_had_override;
    u64 wasm_saved;

    if (!adev)
        return;

    pdev = adev->pdev;
    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&airlock_pci_bind_lock);
    device_lock(&pdev->dev);

    mutex_lock(&airlock_pci_lock);
    if (pci_get_drvdata(pdev) == adev)
        pci_set_drvdata(pdev, NULL);
    mutex_unlock(&airlock_pci_lock);

    mutex_lock(&adev->lock);
    was_unplugged = adev->unplugged;
    auto_bound = adev->auto_bound;
    was_pci_stub = adev->was_pci_stub;
    orig_had_override = adev->orig_had_override;
    if (!was_unplugged) {
        airlock_pci_reset_hw_locked(adev);
        airlock_pci_teardown_bars_locked(adev);
    }
    if (adev->group) {
        airlock_iommu_group_close(adev->group, adev->iommu_ctx);
        iommu_group_put(adev->group);
        adev->group = NULL;
    }
    adev->pdev = NULL;
    mutex_unlock(&adev->lock);

    device_unlock(&pdev->dev);
    if (auto_bound && !was_unplugged)
        airlock_pci_restore_driver_locked(pdev, true, was_pci_stub, orig_had_override);
    mutex_unlock(&airlock_pci_bind_lock);

    pci_dev_put(pdev);
    airlock_wasm_sleep_end(wasm_saved);

    mutex_destroy(&adev->lock);
    kfree(adev);
}

int airlock_kapi_pci_set_iommu(struct airlock_pci_dev *adev,
                               struct airlock_iommu_ctx *new_ctx)
{
    u64 wasm_saved;
    int ret = 0;

    if (!adev || !new_ctx || !new_ctx->domain)
        return -EINVAL;

    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&adev->lock);
    if (adev->unplugged || !adev->group) {
        ret = -ENODEV;
        goto out_unlock;
    }
    if (adev->iommu_ctx == new_ctx)
        goto out_unlock;
    ret = airlock_iommu_group_switch(adev->group, new_ctx);
    if (!ret)
        adev->iommu_ctx = new_ctx;
out_unlock:
    mutex_unlock(&adev->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_pci_reset(struct airlock_pci_dev *adev)
{
    struct pci_dev *pdev;
    u64 wasm_saved;
    int ret = 0;

    if (!adev)
        return -EINVAL;
    pdev = READ_ONCE(adev->pdev);
    if (!pdev)
        return -ENODEV;

    wasm_saved = airlock_wasm_sleep_begin();
    device_lock(&pdev->dev);
    mutex_lock(&adev->lock);
    if (adev->unplugged) {
        ret = -ENODEV;
        goto out_unlock;
    }
    airlock_pci_reset_hw_locked(adev);
out_unlock:
    mutex_unlock(&adev->lock);
    device_unlock(&pdev->dev);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_pci_read_config(struct airlock_pci_dev *adev, u16 offset,
                                 u8 size, u32 *out_val)
{
    u64 wasm_saved;
    int ret;

    if (!adev || !out_val || offset >= 256 || (u32)offset + (u32)size > 256)
        return -EINVAL;
    if ((size == 2 && (offset & 1)) || (size == 4 && (offset & 3)) ||
        (size != 1 && size != 2 && size != 4))
        return -EINVAL;

    *out_val = 0;
    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&adev->lock);
    if (adev->unplugged || !adev->pdev) {
        ret = -ENODEV;
        goto out_unlock;
    }

    /*
     * Per PCIe SR-IOV 1.1 §3.4.1.1, hardware config space offsets 0x00..0x03
     * (Vendor ID / Device ID) return 0xFFFF_FFFF on VFs. Synthesize them from
     * Linux's pci_dev fields, matching drivers/vfio/pci/vfio_pci_config.c.
     */
    if (adev->pdev->is_virtfn && offset < 4) {
        if ((u32)offset + (u32)size <= 4) {
            u32 id_dw = ((u32)adev->pdev->device << 16) | (u32)adev->pdev->vendor;

            switch (size) {
            case 1: *out_val = (id_dw >> (offset * 8)) & 0xffU; ret = 0; break;
            case 2: *out_val = (id_dw >> (offset * 8)) & 0xffffU; ret = 0; break;
            case 4: *out_val = id_dw; ret = 0; break;
            default: ret = -EINVAL; break;
            }
        } else {
            ret = -EINVAL;
        }
        goto out_unlock;
    }

    switch (size) {
    case 1: {
        u8 v = 0;

        ret = pci_read_config_byte(adev->pdev, offset, &v);
        *out_val = v;
        ret = ret ? -EIO : 0;
        break;
    }
    case 2: {
        u16 v = 0;

        ret = pci_read_config_word(adev->pdev, offset, &v);
        *out_val = v;
        ret = ret ? -EIO : 0;
        break;
    }
    case 4: {
        u32 v = 0;

        ret = pci_read_config_dword(adev->pdev, offset, &v);
        *out_val = v;
        ret = ret ? -EIO : 0;
        break;
    }
    default:
        ret = -EINVAL;
        break;
    }

out_unlock:
    mutex_unlock(&adev->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_pci_write_config(struct airlock_pci_dev *adev, u16 offset,
                                  u8 size, u32 val)
{
    u64 wasm_saved;
    int ret = 0;

    if (!adev || offset >= 256 || (u32)offset + (u32)size > 256)
        return -EINVAL;
    /* Never allow guest/Wasm to relocate physical BARs (0x10..=0x27). */
    if (offset >= 0x10 && offset <= 0x27)
        return -EINVAL;

    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&adev->lock);
    if (adev->unplugged || !adev->pdev) {
        ret = -ENODEV;
        goto out_unlock;
    }
    switch (size) {
    case 1:
        ret = pci_write_config_byte(adev->pdev, offset, (u8)val) ? -EIO : 0;
        break;
    case 2:
        if (offset & 1) {
            ret = -EINVAL;
            break;
        }
        if (offset == PCI_COMMAND) {
            if (val & PCI_COMMAND_MASTER)
                pci_set_master(adev->pdev);
            else
                pci_clear_master(adev->pdev);
        } else {
            ret = pci_write_config_word(adev->pdev, offset, (u16)val) ? -EIO : 0;
        }
        break;
    case 4:
        if (offset & 3) {
            ret = -EINVAL;
            break;
        }
        ret = pci_write_config_dword(adev->pdev, offset, val) ? -EIO : 0;
        break;
    default:
        ret = -EINVAL;
        break;
    }
out_unlock:
    mutex_unlock(&adev->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_pci_bar_io(struct airlock_pci_dev *adev, u8 bar_idx, u64 offset,
                            u8 size, bool is_write, u64 write_val, u64 *out_val)
{
    u64 wasm_saved;
    int ret = -EINVAL;

    if (!adev || bar_idx >= 6 || !out_val)
        return -EINVAL;
    *out_val = 0;

    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&adev->lock);
    if (adev->unplugged) {
        ret = -ENODEV;
        goto out_unlock;
    }
    if (offset > adev->bar_size[bar_idx] ||
        (u64)size > adev->bar_size[bar_idx] - offset)
        goto out_unlock;

    if (adev->bar_kind[bar_idx] == 1) {
        u16 port = (u16)(adev->bar_pio_base[bar_idx] + offset);

        if (is_write) {
            switch (size) {
            case 1: outb((u8)write_val, port); ret = 0; break;
            case 2: outw((u16)write_val, port); ret = 0; break;
            case 4: outl((u32)write_val, port); ret = 0; break;
            default: ret = -EINVAL; break;
            }
        } else {
            switch (size) {
            case 1: *out_val = inb(port); ret = 0; break;
            case 2: *out_val = inw(port); ret = 0; break;
            case 4: *out_val = inl(port); ret = 0; break;
            default: ret = -EINVAL; break;
            }
        }
    } else if (adev->bar_kind[bar_idx] == 2 || adev->bar_kind[bar_idx] == 3) {
        void __iomem *addr;

        if (!adev->bar_iomap[bar_idx])
            goto out_unlock;
        addr = (u8 __iomem *)adev->bar_iomap[bar_idx] + offset;

        if (is_write) {
            switch (size) {
            case 1: iowrite8((u8)write_val, addr); ret = 0; break;
            case 2: iowrite16((u16)write_val, addr); ret = 0; break;
            case 4: iowrite32((u32)write_val, addr); ret = 0; break;
            case 8: writeq(write_val, addr); ret = 0; break;
            default: ret = -EINVAL; break;
            }
        } else {
            switch (size) {
            case 1: *out_val = ioread8(addr); ret = 0; break;
            case 2: *out_val = ioread16(addr); ret = 0; break;
            case 4: *out_val = ioread32(addr); ret = 0; break;
            case 8: *out_val = readq(addr); ret = 0; break;
            default: ret = -EINVAL; break;
            }
        }
    }
out_unlock:
    mutex_unlock(&adev->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

int airlock_kapi_pci_configure_msix(struct airlock_pci_dev *adev, u16 entry_idx,
                                    bool enabled, u64 guest_addr, u32 guest_data)
{
    struct airlock_msix_slot *slot;
    unsigned long flags;
    u64 wasm_saved;
    int ret = 0;

    if (!adev)
        return -EINVAL;

    wasm_saved = airlock_wasm_sleep_begin();
    mutex_lock(&adev->lock);
    if (adev->unplugged || !adev->pdev) {
        ret = -ENODEV;
        goto out_unlock;
    }
    if (adev->msix_nvec <= 0) {
        ret = -EOPNOTSUPP;
        goto out_unlock;
    }
    if ((int)entry_idx >= adev->msix_nvec) {
        ret = -EINVAL;
        goto out_unlock;
    }

    slot = &adev->msix_slots[entry_idx];

    if (enabled) {
        if (!adev->msix_allocated) {
            int n = pci_alloc_irq_vectors(adev->pdev, (int)entry_idx + 1,
                                          adev->msix_nvec, PCI_IRQ_MSIX);
            if (n < 0) {
                pr_err("BDF 0000:%02x:%02x.%u: pci_alloc_irq_vectors(%d..%d) failed (%d)\n",
                       adev->bdf >> 8, (adev->bdf >> 3) & 0x1f, adev->bdf & 0x7,
                       (int)entry_idx + 1, adev->msix_nvec, n);
                ret = n;
                goto out_unlock;
            }
            adev->msix_nvec = n;
            adev->msix_allocated = true;
        }

        spin_lock_irqsave(&slot->lock, flags);
        slot->guest_addr = guest_addr;
        slot->guest_data = guest_data;
        slot->hv_ptr = adev->hv_ptr;
        spin_unlock_irqrestore(&slot->lock, flags);

        if (!slot->requested) {
            int irq = pci_irq_vector(adev->pdev, entry_idx);

            if (irq < 0) {
                spin_lock_irqsave(&slot->lock, flags);
                slot->hv_ptr = 0;
                spin_unlock_irqrestore(&slot->lock, flags);
                ret = irq;
                goto out_unlock;
            }
            snprintf(slot->irq_name, sizeof(slot->irq_name),
                     "airlock-%02x:%02x.%u-%u",
                     adev->bdf >> 8, (adev->bdf >> 3) & 0x1f,
                     adev->bdf & 0x7, entry_idx);
            ret = request_irq((unsigned int)irq, airlock_msix_isr, 0,
                              slot->irq_name, slot);
            if (ret) {
                spin_lock_irqsave(&slot->lock, flags);
                slot->hv_ptr = 0;
                spin_unlock_irqrestore(&slot->lock, flags);
                goto out_unlock;
            }
            slot->linux_irq = irq;
            slot->requested = true;
        }
    } else {
        if (slot->requested) {
            int irq = slot->linux_irq;

            spin_lock_irqsave(&slot->lock, flags);
            slot->hv_ptr = 0;
            spin_unlock_irqrestore(&slot->lock, flags);
            free_irq((unsigned int)irq, slot);
            slot->requested = false;
            slot->linux_irq = -1;
        }
    }

out_unlock:
    mutex_unlock(&adev->lock);
    airlock_wasm_sleep_end(wasm_saved);
    return ret;
}

/* =========================================================================
 * `/dev/airlock` Misc Device & `airlock-vm` Anonymous Inode Lifecycle
 * ========================================================================= */

static int airlock_vm_release(struct inode *inode, struct file *filp)
{
    void *vm = filp->private_data;

    (void)inode;
    filp->private_data = NULL;
    if (vm)
        airlock_abi_rust_vm_destroy(vm);
    airlock_virt_vm_put();
    module_put(THIS_MODULE);
    return 0;
}

static const struct file_operations airlock_vm_fops = {
    .owner   = THIS_MODULE,
    .release = airlock_vm_release,
};

static long airlock_dev_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    (void)filp;
    switch (cmd) {
    case AIRLOCK_IOC_GET_API_VERSION: {
        u32 ver = AIRLOCK_API_VERSION;

        if (copy_to_user((void __user *)arg, &ver, sizeof(ver)))
            return -EFAULT;
        return 0;
    }
    case AIRLOCK_IOC_GET_CAPS: {
        u32 caps = airlock_abi_rust_get_caps();

        if (copy_to_user((void __user *)arg, &caps, sizeof(caps)))
            return -EFAULT;
        return 0;
    }
    case AIRLOCK_IOC_CREATE_VM: {
        struct airlock_create_vm req;
        void *vm = NULL;
        int ret, vm_fd;

        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;

        if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
            return -EFAULT;

        if (!try_module_get(THIS_MODULE))
            return -ENODEV;

        ret = airlock_virt_vm_get();
        if (ret < 0) {
            module_put(THIS_MODULE);
            return ret;
        }

        ret = airlock_abi_rust_vm_create(&req, &vm);
        if (ret < 0) {
            airlock_virt_vm_put();
            module_put(THIS_MODULE);
            return ret;
        }

        vm_fd = anon_inode_getfd("airlock-vm", &airlock_vm_fops, vm, O_RDWR | O_CLOEXEC);
        if (vm_fd < 0) {
            airlock_abi_rust_vm_destroy(vm);
            airlock_virt_vm_put();
            module_put(THIS_MODULE);
            return vm_fd;
        }
        return vm_fd;
    }
    default:
        return -ENOTTY;
    }
}

static const struct file_operations airlock_dev_fops = {
    .owner          = THIS_MODULE,
    .unlocked_ioctl = airlock_dev_ioctl,
};

static struct miscdevice airlock_miscdev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = "airlock",
    .fops  = &airlock_dev_fops,
    .mode  = 0660,
};

#ifdef X86_VIRT_ARBITER_API
static int airlock_reboot_notify(struct notifier_block *nb, unsigned long code, void *unused)
{
    (void)nb;
    (void)code;
    (void)unused;
    WRITE_ONCE(airlock_rebooting, true);
    if (airlock_virt_feat) {
        cpus_read_lock();
        mutex_lock(&airlock_virt_lock);
        airlock_virt_release_locked();
        mutex_unlock(&airlock_virt_lock);
        cpus_read_unlock();
    }
    return NOTIFY_DONE;
}

static struct notifier_block airlock_reboot_nb = {
    .notifier_call = airlock_reboot_notify,
};

static int __init airlock_mod_init(void)
{
    u32 caps;
    int ret;

    airlock_init_xsave_caps();
    airlock_init_vmx_caps();

    if (boot_cpu_has(X86_FEATURE_SVM))
        airlock_virt_feat = X86_FEATURE_SVM;
    else if (boot_cpu_has(X86_FEATURE_VMX))
        airlock_virt_feat = X86_FEATURE_VMX;

    ret = airlock_alloc_percpu_areas();
    if (ret) {
        airlock_free_percpu_areas();
        return ret;
    }

    if (airlock_virt_feat) {
        ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "airlock/virt:online",
                                airlock_virt_cpu_online, airlock_virt_cpu_offline);
        if (ret < 0) {
            airlock_free_percpu_areas();
            return ret;
        }
        airlock_virt_cpuhp_state = ret;
    }

    ret = airlock_abi_rust_init();
    if (ret)
        goto err_unreg_cpuhp;

    ret = register_reboot_notifier(&airlock_reboot_nb);
    if (ret)
        goto err_rust_exit;

    x86_virt_register_emergency_callback(airlock_emergency_disable_virt_cpu);

    airlock_register_syscore();

    ret = pci_register_driver(&airlock_pci_driver);
    if (ret)
        goto err_unreg_syscore;

    ret = misc_register(&airlock_miscdev);
    if (ret)
        goto err_unreg_pci;

    caps = airlock_abi_rust_get_caps();
    if (airlock_virt_feat == X86_FEATURE_SVM) {
        u32 asid_min = 0, asid_max = 0;
        int arc = x86_virt_get_asid_range(X86_VIRT_ASID_SLOT_SECONDARY,
                                          &asid_min, &asid_max);

        if (arc == 0)
            pr_info("loaded (/dev/airlock ready, caps=0x%x, x86/virt arbiter active, svm asids=[%u..%u])\n",
                    caps, asid_min, asid_max);
        else
            pr_info("loaded (/dev/airlock ready, caps=0x%x, x86/virt arbiter active, svm asid_range rc=%d)\n",
                    caps, arc);
    } else if (airlock_virt_feat == X86_FEATURE_VMX) {
        pr_info("loaded (/dev/airlock ready, caps=0x%x, x86/virt arbiter active, vmx)\n",
                caps);
    } else {
        pr_info("loaded (/dev/airlock ready, caps=0x%x, x86/virt arbiter active, no hw-virt)\n",
                caps);
    }
    return 0;

err_unreg_pci:
    pci_unregister_driver(&airlock_pci_driver);
err_unreg_syscore:
    airlock_unregister_syscore();
    x86_virt_unregister_emergency_callback(airlock_emergency_disable_virt_cpu);
    x86_virt_unregister_owner(&airlock_virt_owner);
    unregister_reboot_notifier(&airlock_reboot_nb);
err_rust_exit:
    airlock_abi_rust_exit();
err_unreg_cpuhp:
    if (airlock_virt_cpuhp_state >= 0) {
        cpuhp_remove_state(airlock_virt_cpuhp_state);
        airlock_virt_cpuhp_state = -1;
    }
    airlock_free_percpu_areas();
    return ret;
}

static void __exit airlock_mod_exit(void)
{
    misc_deregister(&airlock_miscdev);
    pci_unregister_driver(&airlock_pci_driver);
    airlock_unregister_syscore();
    unregister_reboot_notifier(&airlock_reboot_nb);
    if (airlock_virt_cpuhp_state >= 0) {
        cpuhp_remove_state(airlock_virt_cpuhp_state);
        airlock_virt_cpuhp_state = -1;
    }
    x86_virt_unregister_emergency_callback(airlock_emergency_disable_virt_cpu);
    x86_virt_unregister_owner(&airlock_virt_owner);
#ifdef CONFIG_USER_RETURN_NOTIFIER
    cpus_read_lock();
    on_each_cpu(airlock_uret_drop_ipi, NULL, 1);
    cpus_read_unlock();
#endif
    airlock_abi_rust_exit();
    airlock_free_percpu_areas();
    pr_info("unloaded\n");
}
#else /* !X86_VIRT_ARBITER_API */
static int airlock_reboot_notify(struct notifier_block *nb, unsigned long code, void *unused)
{
    (void)nb;
    (void)code;
    (void)unused;
    WRITE_ONCE(airlock_rebooting, true);
    if (boot_cpu_has(X86_FEATURE_SVM)) {
        cpus_read_lock();
        mutex_lock(&airlock_svm_lock);
        airlock_svm_release_locked();
        mutex_unlock(&airlock_svm_lock);
        cpus_read_unlock();
    }
    return NOTIFY_DONE;
}

static struct notifier_block airlock_reboot_nb = {
    .notifier_call = airlock_reboot_notify,
};

static int airlock_module_notify(struct notifier_block *nb, unsigned long action, void *data)
{
    struct module *mod = data;

    (void)nb;
    if (!boot_cpu_has(X86_FEATURE_SVM) || !mod || strcmp(mod->name, "kvm_amd") != 0)
        return NOTIFY_DONE;

    switch (action) {
    case MODULE_STATE_COMING:
        cpus_read_lock();
        mutex_lock(&airlock_svm_lock);
        WRITE_ONCE(airlock_svm_kvm_present, true);
        airlock_svm_release_locked();
        mutex_unlock(&airlock_svm_lock);
        cpus_read_unlock();
        break;
    case MODULE_STATE_GOING:
        cpus_read_lock();
        mutex_lock(&airlock_svm_lock);
        WRITE_ONCE(airlock_svm_kvm_present, false);
        if (!READ_ONCE(airlock_rebooting) && airlock_svm_active_vms > 0)
            airlock_svm_claim_locked();
        mutex_unlock(&airlock_svm_lock);
        cpus_read_unlock();
        break;
    default:
        break;
    }
    return NOTIFY_DONE;
}

static struct notifier_block airlock_module_nb = {
    .notifier_call = airlock_module_notify,
};

static int __init airlock_mod_init(void)
{
    int ret;

    airlock_init_xsave_caps();
    airlock_init_vmx_caps();

    ret = airlock_alloc_percpu_areas();
    if (ret) {
        airlock_free_percpu_areas();
        return ret;
    }

    if (boot_cpu_has(X86_FEATURE_SVM)) {
        ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "airlock/svm:online",
                                airlock_svm_cpu_online, airlock_svm_cpu_offline);
        if (ret < 0) {
            airlock_free_percpu_areas();
            return ret;
        }
        airlock_svm_cpuhp_state = ret;
    }

    ret = airlock_abi_rust_init();
    if (ret)
        goto err_unreg_cpuhp;

    ret = register_reboot_notifier(&airlock_reboot_nb);
    if (ret)
        goto err_rust_exit;

    ret = register_module_notifier(&airlock_module_nb);
    if (ret)
        goto err_unreg_reboot;

    airlock_register_syscore();

    ret = pci_register_driver(&airlock_pci_driver);
    if (ret)
        goto err_unreg_syscore;

    ret = misc_register(&airlock_miscdev);
    if (ret)
        goto err_unreg_pci;

    pr_info("loaded (/dev/airlock ready, caps=0x%x)\n", airlock_abi_rust_get_caps());
    return 0;

err_unreg_pci:
    pci_unregister_driver(&airlock_pci_driver);
err_unreg_syscore:
    airlock_unregister_syscore();
    unregister_module_notifier(&airlock_module_nb);
err_unreg_reboot:
    unregister_reboot_notifier(&airlock_reboot_nb);
err_rust_exit:
    airlock_abi_rust_exit();
err_unreg_cpuhp:
    if (airlock_svm_cpuhp_state >= 0) {
        cpuhp_remove_state(airlock_svm_cpuhp_state);
        airlock_svm_cpuhp_state = -1;
    }
    airlock_free_percpu_areas();
    return ret;
}

static void __exit airlock_mod_exit(void)
{
    misc_deregister(&airlock_miscdev);
    pci_unregister_driver(&airlock_pci_driver);
    airlock_unregister_syscore();
    unregister_module_notifier(&airlock_module_nb);
    unregister_reboot_notifier(&airlock_reboot_nb);
    airlock_abi_rust_exit();
    if (airlock_svm_cpuhp_state >= 0) {
        cpuhp_remove_state(airlock_svm_cpuhp_state);
        airlock_svm_cpuhp_state = -1;
    }
    airlock_free_percpu_areas();
    pr_info("unloaded\n");
}
#endif /* X86_VIRT_ARBITER_API */

module_init(airlock_mod_init);
module_exit(airlock_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Airlock Ring-0 Wasm VMM Core Host (KVM-independent)");
MODULE_AUTHOR("Airlock Contributors");
