/* Bare-metal x86-64 SMP PVH hypervisor conformance guest for KVM vs Airlock differential testing. */

#include <stdint.h>
#include <stddef.h>

/* ---------------- Port I/O & CPU primitives ---------------- */

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void outw(uint16_t port, uint16_t val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}

static inline void cpuid(uint32_t leaf, uint32_t subleaf,
                         uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(subleaf));
}

static inline uint64_t rdmsr(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

static inline void wrmsr(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

static inline uint64_t rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t rdtscp(uint32_t *aux) {
    uint32_t lo, hi, c;
    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(c));
    if (aux) *aux = c;
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t read_cr0(void) {
    uint64_t v;
    __asm__ volatile("movq %%cr0, %0" : "=r"(v));
    return v;
}

static inline void write_cr0(uint64_t v) {
    __asm__ volatile("movq %0, %%cr0" : : "r"(v) : "memory");
}

static inline uint64_t read_cr4(void) {
    uint64_t v;
    __asm__ volatile("movq %%cr4, %0" : "=r"(v));
    return v;
}

static inline void write_cr4(uint64_t v) {
    __asm__ volatile("movq %0, %%cr4" : : "r"(v) : "memory");
}

static inline void pause_cpu(void) {
    __asm__ volatile("pause" ::: "memory");
}

static inline void mfence(void) {
    __asm__ volatile("mfence" ::: "memory");
}

static inline void lfence(void) {
    __asm__ volatile("lfence" ::: "memory");
}

static inline void sti(void) {
    __asm__ volatile("sti" ::: "memory");
}

static inline void cli(void) {
    __asm__ volatile("cli" ::: "memory");
}

static inline void sti_hlt(void) {
    __asm__ volatile("sti; hlt" ::: "memory");
}

static inline void cli_hlt(void) {
    for (;;) {
        __asm__ volatile("cli; hlt" ::: "memory");
    }
}

/* ---------------- Serial Console (COM1 0x3F8) ---------------- */

static volatile uint32_t serial_lock = 0;

static void serial_acquire(void) {
    while (__atomic_test_and_set(&serial_lock, __ATOMIC_ACQUIRE)) {
        pause_cpu();
    }
}

static void serial_release(void) {
    __atomic_clear(&serial_lock, __ATOMIC_RELEASE);
}

static void serial_init(void) {
    outb(0x3F8 + 1, 0x00);
    outb(0x3F8 + 3, 0x80);
    outb(0x3F8 + 0, 0x01);
    outb(0x3F8 + 1, 0x00);
    outb(0x3F8 + 3, 0x03);
    outb(0x3F8 + 2, 0xC7);
    outb(0x3F8 + 4, 0x03);
}

static void serial_putc_unlocked(char c) {
    for (int i = 0; i < 100000; i++) {
        if (inb(0x3F8 + 5) & 0x20) break;
    }
    outb(0x3F8, (uint8_t)c);
}

static void prints_unlocked(const char *s) {
    while (*s) {
        serial_putc_unlocked(*s++);
    }
}

static void prints(const char *s) {
    serial_acquire();
    prints_unlocked(s);
    serial_release();
}

static void print_hex64_unlocked(uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    prints_unlocked("0x");
    int started = 0;
    for (int i = 60; i >= 0; i -= 4) {
        uint8_t nib = (uint8_t)((v >> i) & 0xf);
        if (nib || started || i == 0) {
            serial_putc_unlocked(hex[nib]);
            started = 1;
        }
    }
}

static void print_u64_unlocked(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        serial_putc_unlocked('0');
        return;
    }
    while (v > 0) {
        buf[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        serial_putc_unlocked(buf[--n]);
    }
}

static void print_kv_hex(const char *label, uint64_t val) {
    serial_acquire();
    prints_unlocked(label);
    print_hex64_unlocked(val);
    prints_unlocked("\n");
    serial_release();
}

static void print_fail(const char *tag, const char *detail, uint64_t a, uint64_t b) {
    serial_acquire();
    prints_unlocked("[CONF_FAIL] ");
    prints_unlocked(tag);
    prints_unlocked(": ");
    prints_unlocked(detail);
    prints_unlocked(" (a=");
    print_hex64_unlocked(a);
    prints_unlocked(" b=");
    print_hex64_unlocked(b);
    prints_unlocked(")\n");
    serial_release();
}

static void acpi_poweroff(void) {
    /* PM1a_CNT SLP_TYP=5 (0x1400) | SLP_EN (0x2000) -> 0x3400, and alioth board exit value 0x34 at 0x600. */
    outw(0x600, 0x34);
    outw(0x600, 0x3400);
    outw(0x604, 0x2000);
    cli_hlt();
}

/* ---------------- Architectural Constants ---------------- */

#define MSR_IA32_TSC_ADJUST     0x0000003BU
#define MSR_IA32_APIC_BASE      0x0000001BU
#define MSR_IA32_TSC_DEADLINE   0x000006E0U
#define MSR_IA32_TSC_AUX        0xC0000103U

#define MSR_X2APIC_ID           0x00000802U
#define MSR_X2APIC_TPR          0x00000808U
#define MSR_X2APIC_PPR          0x0000080AU
#define MSR_X2APIC_EOI          0x0000080BU
#define MSR_X2APIC_SPIV         0x0000080FU
#define MSR_X2APIC_ISR0         0x00000810U
#define MSR_X2APIC_IRR0         0x00000820U
#define MSR_X2APIC_ICR          0x00000830U
#define MSR_X2APIC_LVT_TIMER    0x00000832U
#define MSR_X2APIC_SELF_IPI     0x0000083FU

#define MSR_KVM_WALL_CLOCK_NEW  0x4B564D00U
#define MSR_KVM_SYSTEM_TIME_NEW 0x4B564D01U
#define MSR_KVM_PV_EOI_EN       0x4B564D04U

#define VEC_SELF_IPI            0x40U
#define VEC_TPR_TEST            0x42U
#define VEC_TSC_DEADLINE        0x44U
#define VEC_PV_EOI              0x45U
#define VEC_SMP_IPI_AP          0x46U
#define VEC_SMP_IPI_BSP         0x47U
#define VEC_HIGH_PRIO           0x60U

/* ---------------- 64-bit IDT & Exception / Interrupt State ---------------- */

struct idt_entry {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
} __attribute__((packed));

struct idt_desc {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

struct gp_frame {
    uint64_t r11, r10, r9, r8, rdi, rsi, rbp, rbx, rdx, rcx, rax;
    uint64_t err_code, rip, cs, rflags, rsp, ss;
};

static struct idt_entry idt[256] __attribute__((aligned(16)));
static struct idt_desc idt_ptr;

extern void isr_gp_stub(void);
extern void isr_vec_40(void);
extern void isr_vec_42(void);
extern void isr_vec_44(void);
extern void isr_vec_45(void);
extern void isr_vec_46(void);
extern void isr_vec_47(void);
extern void isr_vec_60(void);

extern void run_fpu_exit_test(const uint64_t in_qwords[16], uint64_t out_qwords[16], uint32_t msr);
extern uint8_t ap_trampoline_start[];
extern uint8_t ap_trampoline_end[];

static volatile uint32_t expect_msr_gp = 0;
static volatile uint32_t gp_count = 0;
static volatile uint64_t last_gp_err = 0;

static volatile uint32_t vec_count[256];
static volatile uint64_t timer_fired_tsc = 0;

static volatile uint32_t pv_eoi_word __attribute__((aligned(64))) = 0;
static volatile uint32_t pv_eoi_seen_set = 0;

static volatile uint32_t ap_ready = 0;
static volatile uint32_t ap_apic_id = 0xFFFFFFFFU;
static volatile uint32_t ap_ipi_ack = 0;
static volatile uint32_t ap_stop = 0;

static void idt_set_gate(uint8_t vec, void (*handler)(void)) {
    uint64_t addr = (uint64_t)(uintptr_t)handler;
    idt[vec].offset_low = (uint16_t)(addr & 0xFFFFU);
    idt[vec].selector = 0x08;
    idt[vec].ist = 0;
    idt[vec].type_attr = 0x8E;
    idt[vec].offset_mid = (uint16_t)((addr >> 16) & 0xFFFFU);
    idt[vec].offset_high = (uint32_t)(addr >> 32);
    idt[vec].zero = 0;
}

static inline void load_idt(void) {
    __asm__ volatile("lidt %0" : : "m"(idt_ptr));
}

static void idt_init_bsp(void) {
    idt_set_gate(13, isr_gp_stub);
    idt_set_gate(VEC_SELF_IPI, isr_vec_40);
    idt_set_gate(VEC_TPR_TEST, isr_vec_42);
    idt_set_gate(VEC_TSC_DEADLINE, isr_vec_44);
    idt_set_gate(VEC_PV_EOI, isr_vec_45);
    idt_set_gate(VEC_SMP_IPI_AP, isr_vec_46);
    idt_set_gate(VEC_SMP_IPI_BSP, isr_vec_47);
    idt_set_gate(VEC_HIGH_PRIO, isr_vec_60);
    idt_ptr.limit = (uint16_t)(sizeof(idt) - 1);
    idt_ptr.base = (uint64_t)(uintptr_t)idt;
    load_idt();
}

void handle_gp_fault(struct gp_frame *f) {
    const uint8_t *ip = (const uint8_t *)(uintptr_t)f->rip;
    if (__atomic_load_n(&expect_msr_gp, __ATOMIC_ACQUIRE) &&
        ip[0] == 0x0F && (ip[1] == 0x32 || ip[1] == 0x30)) {
        __atomic_fetch_add(&gp_count, 1, __ATOMIC_ACQ_REL);
        last_gp_err = f->err_code;
        f->rip += 2;
        f->rax = 0;
        f->rdx = 0;
        return;
    }
    print_fail("UNEXPECTED_GP", "unexpected #GP fault", f->rip, f->err_code);
    acpi_poweroff();
}

static inline int lock_btr0(volatile uint32_t *word) {
    uint8_t old_bit;
    __asm__ volatile("lock btrl $0, %1; setc %0"
                     : "=q"(old_bit), "+m"(*word)
                     :
                     : "cc", "memory");
    return (int)old_bit;
}

void handle_irq_vector(uint32_t vec) {
    if (vec < 256) {
        __atomic_fetch_add(&vec_count[vec], 1, __ATOMIC_ACQ_REL);
    }
    if (vec == VEC_TSC_DEADLINE) {
        timer_fired_tsc = rdtsc();
    }
    if (vec == VEC_PV_EOI) {
        if (lock_btr0(&pv_eoi_word)) {
            __atomic_fetch_add(&pv_eoi_seen_set, 1, __ATOMIC_ACQ_REL);
            /* Intentionally skip MSR_X2APIC_EOI when PV-EOI fast path succeeded. */
            return;
        }
        wrmsr(MSR_X2APIC_EOI, 0);
        return;
    }
    if (vec == VEC_SMP_IPI_AP) {
        __atomic_fetch_add(&ap_ipi_ack, 1, __ATOMIC_ACQ_REL);
        wrmsr(MSR_X2APIC_EOI, 0);
        /* Reply back to BSP (APIC ID 0) with VEC_SMP_IPI_BSP. */
        wrmsr(MSR_X2APIC_ICR, (0ULL << 32) | (uint64_t)VEC_SMP_IPI_BSP);
        return;
    }
    wrmsr(MSR_X2APIC_EOI, 0);
}

/* ---------------- CPU / APIC / Timing Helpers ---------------- */

static void enable_sse_state(void) {
    uint64_t cr0 = read_cr0();
    cr0 &= ~(1ULL << 2); /* clear EM */
    cr0 &= ~(1ULL << 3); /* clear TS */
    cr0 |= (1ULL << 1) | (1ULL << 5); /* set MP | NE */
    write_cr0(cr0);

    uint64_t cr4 = read_cr4();
    cr4 |= (1ULL << 9) | (1ULL << 10); /* OSFXSR | OSXMMEXCPT */
    write_cr4(cr4);
}

static void enable_x2apic(void) {
    uint64_t apic_base = rdmsr(MSR_IA32_APIC_BASE);
    apic_base |= (1ULL << 11) | (1ULL << 10); /* EN | EXTD */
    wrmsr(MSR_IA32_APIC_BASE, apic_base);
    wrmsr(MSR_X2APIC_TPR, 0);
    wrmsr(MSR_X2APIC_SPIV, 0x1FFU);
}

static void busy_delay_tsc(uint64_t cycles) {
    uint64_t start = rdtsc();
    while ((rdtsc() - start) < cycles) {
        pause_cpu();
    }
}

static int wait_eq_u32(volatile uint32_t *ptr, uint32_t want, uint64_t timeout_cycles) {
    uint64_t start = rdtsc();
    while (__atomic_load_n(ptr, __ATOMIC_ACQUIRE) != want) {
        if ((rdtsc() - start) > timeout_cycles) {
            return 0;
        }
        pause_cpu();
    }
    return 1;
}

static int check_isr_zero(void) {
    for (uint32_t i = 0; i < 8; i++) {
        if (rdmsr(MSR_X2APIC_ISR0 + i) != 0) return 0;
    }
    return 1;
}

/* ---------------- 10 Differential Conformance Checks ---------------- */

static int check_cpuid(void) {
    uint32_t a, b, c, d;
    cpuid(0, 0, &a, &b, &c, &d);
    if (a < 0x0DU || b == 0 || c == 0 || d == 0) {
        print_fail("CONF_CPUID", "leaf 0 max_basic or vendor invalid", a, b);
        return 0;
    }

    uint32_t a1, b1, c1, d1;
    cpuid(1, 0, &a1, &b1, &c1, &d1);
    if ((c1 & (1U << 21)) == 0) {
        print_fail("CONF_CPUID", "x2APIC bit not set in CPUID.1:ECX", c1, d1);
        return 0;
    }
    if ((d1 & (1U << 4)) == 0) {
        print_fail("CONF_CPUID", "TSC bit not set in CPUID.1:EDX", c1, d1);
        return 0;
    }

    /* Subleaf sensitivity check on 0xD XSAVE state size / support vs subleaf 1. */
    uint32_t xd0_a, xd0_b, xd0_c, xd0_d;
    uint32_t xdc1_a, xdc1_b, xdc1_c, xdc1_d;
    cpuid(0x0D, 0, &xd0_a, &xd0_b, &xd0_c, &xd0_d);
    cpuid(0x0D, 1, &xdc1_a, &xdc1_b, &xdc1_c, &xdc1_d);
    if (xd0_a == 0 || (xd0_b == xdc1_b && xd0_c == xdc1_c && xd0_a == xdc1_a)) {
        print_fail("CONF_CPUID", "CPUID.0xD subleaf sensitivity failed", xd0_a, xdc1_a);
        return 0;
    }

    /* KVM hypervisor signature 0x40000000 ("KVMKVMKVM\0\0\0") and feature leaf 0x40000001. */
    uint32_t ka, kb, kc, kd;
    cpuid(0x40000000U, 0, &ka, &kb, &kc, &kd);
    if (kb != 0x4B4D564BU || kc != 0x564B4D56U || kd != 0x0000004DU) {
        print_fail("CONF_CPUID", "unexpected hypervisor vendor at 0x40000000", kb, kc);
        return 0;
    }

    uint32_t kfa, kfb, kfc, kfd;
    cpuid(0x40000001U, 0, &kfa, &kfb, &kfc, &kfd);
    /* Require KVM_FEATURE_CLOCKSOURCE2 (bit 3) and KVM_FEATURE_PV_EOI (bit 6). */
    if ((kfa & ((1U << 3) | (1U << 6))) != ((1U << 3) | (1U << 6))) {
        print_fail("CONF_CPUID", "missing CLOCKSOURCE2 or PV_EOI feature bit", kfa, 0);
        return 0;
    }

    /* Extended max leaf >= 0x80000008. */
    uint32_t xa, xb, xc, xd;
    cpuid(0x80000000U, 0, &xa, &xb, &xc, &xd);
    if (xa < 0x80000008U) {
        print_fail("CONF_CPUID", "extended max leaf < 0x80000008", xa, 0);
        return 0;
    }

    /* CPUID.1:ECX[OSXSAVE] (bit 27) must reflect CR4.OSXSAVE (currently 0). */
    if ((c1 & (1U << 27)) != 0) {
        print_fail("CONF_CPUID", "OSXSAVE bit set in CPUID.1:ECX when CR4.OSXSAVE=0", c1, read_cr4());
        return 0;
    }

    /* Diagnostic log of out-of-range leaves and TSC-Deadline bit for differential comparison. */
    uint32_t oa, ob, oc, od;
    cpuid(0x4FFFFFFFU, 0, &oa, &ob, &oc, &od);
    print_kv_hex("[CONF_INFO] cpuid.1:ecx=", c1);
    print_kv_hex("[CONF_INFO] cpuid.4fffffff:eax=", oa);

    prints("CONF_CPUID_OK\n");
    return 1;
}

static int check_tsc(void) {
    uint64_t t0 = rdtsc();
    pause_cpu();
    uint64_t t1 = rdtsc();
    if (t1 <= t0) {
        print_fail("CONF_TSC", "rdtsc did not advance monotonically", t0, t1);
        return 0;
    }

    /* Check RDTSCP + IA32_TSC_AUX roundtrip. */
    uint64_t orig_aux = rdmsr(MSR_IA32_TSC_AUX);
    wrmsr(MSR_IA32_TSC_AUX, 0x1234U);
    uint32_t aux = 0;
    uint64_t t2 = rdtscp(&aux);
    wrmsr(MSR_IA32_TSC_AUX, orig_aux);
    if (aux != 0x1234U || t2 < t1) {
        print_fail("CONF_TSC", "rdtscp aux mismatch or regression", aux, t2);
        return 0;
    }

    /* Check IA32_TSC_ADJUST read/write + restore cleanly. */
    uint64_t orig_adj = rdmsr(MSR_IA32_TSC_ADJUST);
    uint64_t delta = 100000000ULL;
    wrmsr(MSR_IA32_TSC_ADJUST, orig_adj + delta);
    uint64_t rb_adj = rdmsr(MSR_IA32_TSC_ADJUST);
    uint64_t t3 = rdtsc();
    wrmsr(MSR_IA32_TSC_ADJUST, orig_adj);
    if (rb_adj != orig_adj + delta) {
        print_fail("CONF_TSC", "IA32_TSC_ADJUST readback mismatch", rb_adj, orig_adj + delta);
        return 0;
    }
    if (t3 <= t2) {
        print_fail("CONF_TSC", "rdtsc regressed after IA32_TSC_ADJUST", t2, t3);
        return 0;
    }

    prints("CONF_TSC_OK\n");
    return 1;
}

static int check_gp_msr(void) {
    gp_count = 0;
    last_gp_err = 0xDEADBEEFULL;
    __atomic_store_n(&expect_msr_gp, 1, __ATOMIC_RELEASE);

    /* Unimplemented / invalid MSR must inject #GP(0) on both RDMSR and WRMSR. */
    (void)rdmsr(0xDEADBEEFU);
    uint32_t after_rd = __atomic_load_n(&gp_count, __ATOMIC_ACQUIRE);
    if (after_rd != 1 || last_gp_err != 0) {
        __atomic_store_n(&expect_msr_gp, 0, __ATOMIC_RELEASE);
        print_fail("CONF_GP_MSR", "rdmsr(0xdeadbeef) did not #GP(0)", after_rd, last_gp_err);
        return 0;
    }

    last_gp_err = 0xDEADBEEFULL;
    wrmsr(0xDEADBEEFU, 0x12345678ULL);
    uint32_t after_wr = __atomic_load_n(&gp_count, __ATOMIC_ACQUIRE);
    __atomic_store_n(&expect_msr_gp, 0, __ATOMIC_RELEASE);
    if (after_wr != 2 || last_gp_err != 0) {
        print_fail("CONF_GP_MSR", "wrmsr(0xdeadbeef) did not #GP(0)", after_wr, last_gp_err);
        return 0;
    }

    prints("CONF_GP_MSR_OK\n");
    return 1;
}

static int check_x2apic_self_ipi(void) {
    uint64_t id = rdmsr(MSR_X2APIC_ID);
    if (id != 0) {
        print_fail("CONF_X2APIC_SELF_IPI", "BSP x2APIC ID != 0", id, 0);
        return 0;
    }

    __atomic_store_n(&vec_count[VEC_SELF_IPI], 0, __ATOMIC_RELEASE);
    sti();

    /* 1. Deliver via SELF_IPI MSR (0x83F). */
    wrmsr(MSR_X2APIC_SELF_IPI, VEC_SELF_IPI);
    if (!wait_eq_u32(&vec_count[VEC_SELF_IPI], 1, 500000000ULL)) {
        print_fail("CONF_X2APIC_SELF_IPI", "SELF_IPI did not fire", vec_count[VEC_SELF_IPI], 1);
        return 0;
    }

    /* 2. Deliver via x2APIC ICR fixed self-dest (0x830). */
    wrmsr(MSR_X2APIC_ICR, (0ULL << 32) | (uint64_t)VEC_SELF_IPI);
    if (!wait_eq_u32(&vec_count[VEC_SELF_IPI], 2, 500000000ULL)) {
        print_fail("CONF_X2APIC_SELF_IPI", "ICR self-IPI did not fire", vec_count[VEC_SELF_IPI], 2);
        return 0;
    }

    if (!check_isr_zero()) {
        print_fail("CONF_X2APIC_SELF_IPI", "ISR not cleared after EOI", rdmsr(MSR_X2APIC_ISR0 + 2), 0);
        return 0;
    }

    prints("CONF_X2APIC_SELF_IPI_OK\n");
    return 1;
}

static int check_tpr_mask(void) {
    __atomic_store_n(&vec_count[VEC_TPR_TEST], 0, __ATOMIC_RELEASE);
    __atomic_store_n(&vec_count[VEC_HIGH_PRIO], 0, __ATOMIC_RELEASE);
    sti();

    /* TPR = 0x50: masks class 4 (0x42), allows class 6 (0x60). */
    wrmsr(MSR_X2APIC_TPR, 0x50U);
    uint64_t ppr = rdmsr(MSR_X2APIC_PPR);
    if ((ppr & 0xF0U) != 0x50U) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "PPR did not reflect TPR=0x50", ppr, 0x50U);
        return 0;
    }

    wrmsr(MSR_X2APIC_SELF_IPI, VEC_TPR_TEST);
    busy_delay_tsc(5000000ULL);
    if (__atomic_load_n(&vec_count[VEC_TPR_TEST], __ATOMIC_ACQUIRE) != 0) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "vector 0x42 delivered while TPR=0x50", vec_count[VEC_TPR_TEST], 0);
        return 0;
    }

    /* Verify IRR bit 0x42 (IRR2 bit 2) is pending. */
    uint64_t irr2 = rdmsr(MSR_X2APIC_IRR0 + (VEC_TPR_TEST >> 5));
    if ((irr2 & (1ULL << (VEC_TPR_TEST & 31))) == 0) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "vector 0x42 missing from IRR while masked", irr2, 0);
        return 0;
    }

    /* Higher-priority vector 0x60 (class 6 > 5) must deliver even while 0x42 sits in IRR. */
    wrmsr(MSR_X2APIC_SELF_IPI, VEC_HIGH_PRIO);
    if (!wait_eq_u32(&vec_count[VEC_HIGH_PRIO], 1, 500000000ULL) ||
        __atomic_load_n(&vec_count[VEC_TPR_TEST], __ATOMIC_ACQUIRE) != 0) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "higher-prio 0x60 or masking check failed",
                   vec_count[VEC_HIGH_PRIO], vec_count[VEC_TPR_TEST]);
        return 0;
    }

    /* Boundary check: TPR = 0x40 (class 4 == 0x42 >> 4) MUST still mask 0x42. */
    wrmsr(MSR_X2APIC_TPR, 0x40U);
    busy_delay_tsc(5000000ULL);
    if (__atomic_load_n(&vec_count[VEC_TPR_TEST], __ATOMIC_ACQUIRE) != 0) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "vector 0x42 delivered at equal priority TPR=0x40",
                   vec_count[VEC_TPR_TEST], 0);
        return 0;
    }

    /* Lowering TPR = 0x30 (class 3 < 4) must release pending 0x42 immediately. */
    wrmsr(MSR_X2APIC_TPR, 0x30U);
    if (!wait_eq_u32(&vec_count[VEC_TPR_TEST], 1, 500000000ULL)) {
        wrmsr(MSR_X2APIC_TPR, 0);
        print_fail("CONF_TPR_MASK", "pending 0x42 did not deliver when TPR lowered to 0x30",
                   vec_count[VEC_TPR_TEST], 1);
        return 0;
    }

    wrmsr(MSR_X2APIC_TPR, 0);
    prints("CONF_TPR_MASK_OK\n");
    return 1;
}

static int check_tsc_deadline(void) {
    uint32_t a, b, c, d;
    cpuid(1, 0, &a, &b, &c, &d);
    if ((c & (1U << 24)) == 0) {
        print_fail("CONF_TSC_DEADLINE", "CPUID.1:ECX bit 24 (TSC-Deadline) unset", c, 0);
        return 0;
    }

    __atomic_store_n(&vec_count[VEC_TSC_DEADLINE], 0, __ATOMIC_RELEASE);
    timer_fired_tsc = 0;
    sti();

    /* LVT Timer mode = 10b (bits 18:17 = 2 -> 0x40000), unmasked, vector 0x44. */
    wrmsr(MSR_X2APIC_LVT_TIMER, (2ULL << 17) | (uint64_t)VEC_TSC_DEADLINE);
    mfence();

    uint64_t start = rdtsc();
    uint64_t deadline = start + 10000000ULL;
    wrmsr(MSR_IA32_TSC_DEADLINE, deadline);

    if (!wait_eq_u32(&vec_count[VEC_TSC_DEADLINE], 1, 2000000000ULL)) {
        wrmsr(MSR_X2APIC_LVT_TIMER, (1ULL << 16) | VEC_TSC_DEADLINE);
        wrmsr(MSR_IA32_TSC_DEADLINE, 0);
        print_fail("CONF_TSC_DEADLINE", "TSC-Deadline timer interrupt did not fire",
                   vec_count[VEC_TSC_DEADLINE], deadline);
        return 0;
    }

    if (timer_fired_tsc < deadline) {
        wrmsr(MSR_X2APIC_LVT_TIMER, (1ULL << 16) | VEC_TSC_DEADLINE);
        wrmsr(MSR_IA32_TSC_DEADLINE, 0);
        print_fail("CONF_TSC_DEADLINE", "TSC-Deadline fired early before deadline",
                   timer_fired_tsc, deadline);
        return 0;
    }

    /* Also test TSC-Deadline with positive guest TSC offset (+3e9 ticks via IA32_TSC_ADJUST). */
    uint64_t orig_adj = rdmsr(MSR_IA32_TSC_ADJUST);
    wrmsr(MSR_IA32_TSC_ADJUST, orig_adj + 3000000000ULL);
    __atomic_store_n(&vec_count[VEC_TSC_DEADLINE], 0, __ATOMIC_RELEASE);
    timer_fired_tsc = 0;
    uint64_t shifted_start = rdtsc();
    uint64_t shifted_deadline = shifted_start + 10000000ULL;
    wrmsr(MSR_IA32_TSC_DEADLINE, shifted_deadline);
    if (!wait_eq_u32(&vec_count[VEC_TSC_DEADLINE], 1, 1500000000ULL)) {
        wrmsr(MSR_X2APIC_LVT_TIMER, (1ULL << 16) | VEC_TSC_DEADLINE);
        wrmsr(MSR_IA32_TSC_DEADLINE, 0);
        wrmsr(MSR_IA32_TSC_ADJUST, orig_adj);
        print_fail("CONF_TSC_DEADLINE", "shifted TSC-Deadline timer did not fire",
                   vec_count[VEC_TSC_DEADLINE], shifted_deadline);
        return 0;
    }
    uint64_t shifted_fired = timer_fired_tsc;
    wrmsr(MSR_X2APIC_LVT_TIMER, (1ULL << 16) | VEC_TSC_DEADLINE);
    wrmsr(MSR_IA32_TSC_DEADLINE, 0);
    wrmsr(MSR_IA32_TSC_ADJUST, orig_adj);
    if (shifted_fired < shifted_deadline) {
        print_fail("CONF_TSC_DEADLINE", "shifted TSC-Deadline fired early",
                   shifted_fired, shifted_deadline);
        return 0;
    }

    prints("CONF_TSC_DEADLINE_OK\n");
    return 1;
}

static int check_pv_eoi(void) {
    pv_eoi_word = 0;
    pv_eoi_seen_set = 0;
    __atomic_store_n(&vec_count[VEC_PV_EOI], 0, __ATOMIC_RELEASE);

    uint64_t gpa = (uint64_t)(uintptr_t)&pv_eoi_word;
    wrmsr(MSR_KVM_PV_EOI_EN, gpa | 1ULL);
    uint64_t rb = rdmsr(MSR_KVM_PV_EOI_EN);
    if (rb != (gpa | 1ULL)) {
        wrmsr(MSR_KVM_PV_EOI_EN, 0);
        print_fail("CONF_PV_EOI", "MSR_KVM_PV_EOI_EN readback mismatch", rb, gpa | 1ULL);
        return 0;
    }

    sti();
    /* Deliver VEC_PV_EOI twice; handler uses `lock btr` fast-EOI or falls back to EOI MSR. */
    for (uint32_t n = 1; n <= 2; n++) {
        wrmsr(MSR_X2APIC_SELF_IPI, VEC_PV_EOI);
        if (!wait_eq_u32(&vec_count[VEC_PV_EOI], n, 500000000ULL)) {
            wrmsr(MSR_KVM_PV_EOI_EN, 0);
            print_fail("CONF_PV_EOI", "PV-EOI interrupt failed to deliver", vec_count[VEC_PV_EOI], n);
            return 0;
        }
    }

    uint32_t seen = __atomic_load_n(&pv_eoi_seen_set, __ATOMIC_ACQUIRE);
    if ((pv_eoi_word & 1U) != 0 || (seen != 2 && seen != 0)) {
        wrmsr(MSR_KVM_PV_EOI_EN, 0);
        print_fail("CONF_PV_EOI", "inconsistent PV-EOI word/acceleration state",
                   seen, pv_eoi_word);
        return 0;
    }
    if (seen == 2) {
        prints("CONF_PV_EOI_ACCEL_OK\n");
    } else {
        prints("[CONF_INFO] pv_eoi=apicv_fallback\n");
    }

    /* Send lower-priority vector 0x40 to confirm virtual ISR truly cleared via EOI. */
    uint32_t before40 = __atomic_load_n(&vec_count[VEC_SELF_IPI], __ATOMIC_ACQUIRE);
    wrmsr(MSR_X2APIC_SELF_IPI, VEC_SELF_IPI);
    if (!wait_eq_u32(&vec_count[VEC_SELF_IPI], before40 + 1, 500000000ULL)) {
        wrmsr(MSR_KVM_PV_EOI_EN, 0);
        print_fail("CONF_PV_EOI", "lower-prio 0x40 blocked after PV-EOI",
                   vec_count[VEC_SELF_IPI], before40 + 1);
        return 0;
    }

    wrmsr(MSR_KVM_PV_EOI_EN, 0);
    prints("CONF_PV_EOI_OK\n");
    return 1;
}

struct pvclock_vcpu_time_info {
    uint32_t version;
    uint32_t pad0;
    uint64_t tsc_timestamp;
    uint64_t system_time;
    uint32_t tsc_to_system_mul;
    int8_t   tsc_shift;
    uint8_t  flags;
    uint8_t  pad[2];
} __attribute__((packed));

struct pvclock_wall_clock {
    uint32_t version;
    uint32_t sec;
    uint32_t nsec;
} __attribute__((packed));

static struct pvclock_vcpu_time_info pvclock_ti __attribute__((aligned(64)));
static struct pvclock_wall_clock pvclock_wc __attribute__((aligned(64)));

static int read_pvclock_ns(uint64_t *out_ns) {
    for (int attempt = 0; attempt < 10000; attempt++) {
        uint32_t v1 = __atomic_load_n(&pvclock_ti.version, __ATOMIC_ACQUIRE);
        lfence();
        if (v1 == 0 || (v1 & 1U) != 0) {
            pause_cpu();
            continue;
        }
        uint64_t tsc_ts = pvclock_ti.tsc_timestamp;
        uint64_t sys_t = pvclock_ti.system_time;
        uint32_t mul = pvclock_ti.tsc_to_system_mul;
        int8_t shift = pvclock_ti.tsc_shift;
        uint64_t tsc = rdtsc();
        lfence();
        uint32_t v2 = __atomic_load_n(&pvclock_ti.version, __ATOMIC_ACQUIRE);
        if (v1 != v2) continue;
        if (mul == 0 || tsc < tsc_ts) {
            return 0;
        }
        uint64_t delta = tsc - tsc_ts;
        if (shift >= 0) {
            delta <<= (uint8_t)shift;
        } else {
            delta >>= (uint8_t)(-shift);
        }
        uint64_t scaled = (uint64_t)(((__uint128_t)delta * (uint64_t)mul) >> 32);
        *out_ns = sys_t + scaled;
        return 1;
    }
    return 0;
}

static int check_pvclock(void) {
    pvclock_wc.version = 0;
    pvclock_wc.sec = 0;
    pvclock_wc.nsec = 0;
    pvclock_ti.version = 0;

    wrmsr(MSR_KVM_WALL_CLOCK_NEW, (uint64_t)(uintptr_t)&pvclock_wc);
    mfence();
    if (pvclock_wc.version == 0 || (pvclock_wc.version & 1U) != 0 || pvclock_wc.sec < 1700000000U) {
        print_fail("CONF_PVCLOCK", "wall clock invalid", pvclock_wc.version, pvclock_wc.sec);
        return 0;
    }

    wrmsr(MSR_KVM_SYSTEM_TIME_NEW, (uint64_t)(uintptr_t)&pvclock_ti | 1ULL);
    mfence();

    uint64_t ns0 = 0, ns1 = 0;
    if (!read_pvclock_ns(&ns0)) {
        print_fail("CONF_PVCLOCK", "initial read_pvclock_ns failed",
                   pvclock_ti.version, pvclock_ti.tsc_to_system_mul);
        return 0;
    }

    busy_delay_tsc(10000000ULL);

    if (!read_pvclock_ns(&ns1)) {
        print_fail("CONF_PVCLOCK", "second read_pvclock_ns failed",
                   pvclock_ti.version, pvclock_ti.tsc_to_system_mul);
        return 0;
    }

    if (ns1 <= ns0 || (ns1 - ns0) > 1000000000ULL) {
        print_fail("CONF_PVCLOCK", "pvclock delta non-monotonic or implausible", ns0, ns1);
        return 0;
    }

    wrmsr(MSR_KVM_SYSTEM_TIME_NEW, 0);
    prints("CONF_PVCLOCK_OK\n");
    return 1;
}

static int check_fpu_isolation(void) {
    uint64_t in_q[16];
    uint64_t out_q[16];

    for (uint32_t iter = 0; iter < 5; iter++) {
        for (int i = 0; i < 16; i++) {
            in_q[i] = 0x0123456789ABCDEFULL ^
                      ((uint64_t)(i + 1 + iter * 17) * 0x9E3779B97F4A7C15ULL);
            out_q[i] = 0;
        }
        run_fpu_exit_test(in_q, out_q, MSR_IA32_APIC_BASE);
        for (int i = 0; i < 16; i++) {
            if (out_q[i] != in_q[i]) {
                print_fail("CONF_FPU_ISOLATION", "XMM state corrupted across VMEXIT",
                           in_q[i], out_q[i]);
                return 0;
            }
        }
    }

    prints("CONF_FPU_ISOLATION_OK\n");
    return 1;
}

static int check_smp_ipi(void) {
    size_t tramp_sz = (size_t)(ap_trampoline_end - ap_trampoline_start);
    if (tramp_sz == 0 || tramp_sz > 0x1000) {
        print_fail("CONF_SMP_IPI", "AP trampoline size invalid", tramp_sz, 0);
        return 0;
    }

    uint8_t *dst = (uint8_t *)(uintptr_t)0x8000ULL;
    for (size_t i = 0; i < tramp_sz; i++) {
        dst[i] = ap_trampoline_start[i];
    }
    mfence();

    __atomic_store_n(&ap_ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ap_apic_id, 0xFFFFFFFFU, __ATOMIC_RELEASE);
    __atomic_store_n(&ap_ipi_ack, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&vec_count[VEC_SMP_IPI_BSP], 0, __ATOMIC_RELEASE);
    sti();

    /* Send INIT assert (delivery mode 5 = INIT, level assert bit 14) to APIC ID 1. */
    wrmsr(MSR_X2APIC_ICR, (1ULL << 32) | 0x00004500ULL);
    busy_delay_tsc(5000000ULL);

    /* Send SIPI vector 0x08 (entry GPA 0x8000) twice per Intel/AMD MP spec. */
    wrmsr(MSR_X2APIC_ICR, (1ULL << 32) | 0x00004608ULL);
    busy_delay_tsc(500000ULL);
    if (__atomic_load_n(&ap_ready, __ATOMIC_ACQUIRE) == 0) {
        wrmsr(MSR_X2APIC_ICR, (1ULL << 32) | 0x00004608ULL);
    }

    if (!wait_eq_u32(&ap_ready, 1, 2000000000ULL)) {
        print_fail("CONF_SMP_IPI", "AP#1 did not come online after INIT/SIPI", ap_ready, 1);
        return 0;
    }

    if (__atomic_load_n(&ap_apic_id, __ATOMIC_ACQUIRE) != 1U) {
        print_fail("CONF_SMP_IPI", "AP#1 x2APIC ID != 1", ap_apic_id, 1);
        return 0;
    }

    /* Send fixed IPI VEC_SMP_IPI_AP (0x46) to AP#1; AP acks and IPIs BSP with 0x47. */
    wrmsr(MSR_X2APIC_ICR, (1ULL << 32) | (uint64_t)VEC_SMP_IPI_AP);
    if (!wait_eq_u32(&ap_ipi_ack, 1, 1000000000ULL)) {
        print_fail("CONF_SMP_IPI", "AP#1 did not acknowledge fixed IPI 0x46", ap_ipi_ack, 1);
        return 0;
    }
    if (!wait_eq_u32(&vec_count[VEC_SMP_IPI_BSP], 1, 1000000000ULL)) {
        print_fail("CONF_SMP_IPI", "BSP did not receive reply IPI 0x47 from AP#1",
                   vec_count[VEC_SMP_IPI_BSP], 1);
        return 0;
    }

    __atomic_store_n(&ap_stop, 1, __ATOMIC_RELEASE);
    prints("CONF_SMP_IPI_OK\n");
    return 1;
}

/* ---------------- BSP & AP Entry Points ---------------- */

void ap_main(void) {
    load_idt();
    enable_sse_state();
    enable_x2apic();
    uint32_t id = (uint32_t)rdmsr(MSR_X2APIC_ID);
    __atomic_store_n(&ap_apic_id, id, __ATOMIC_RELEASE);
    __atomic_store_n(&ap_ready, 1, __ATOMIC_RELEASE);
    sti();
    while (__atomic_load_n(&ap_stop, __ATOMIC_ACQUIRE) == 0) {
        sti_hlt();
    }
    cli_hlt();
}

void bsp_main(void) {
    serial_init();
    prints("CONF_START\n");

    idt_init_bsp();
    enable_sse_state();
    enable_x2apic();

    int failures = 0;
    if (!check_cpuid())          failures++;
    if (!check_tsc())            failures++;
    if (!check_gp_msr())         failures++;
    if (!check_x2apic_self_ipi()) failures++;
    if (!check_tpr_mask())       failures++;
    if (!check_tsc_deadline())   failures++;
    if (!check_pv_eoi())         failures++;
    if (!check_pvclock())        failures++;
    if (!check_fpu_isolation())  failures++;
    if (!check_smp_ipi())        failures++;

    if (failures == 0) {
        prints("CONF_ALL_OK\n");
    } else {
        serial_acquire();
        prints_unlocked("CONF_TOTAL_FAILURES=");
        print_u64_unlocked((uint64_t)failures);
        prints_unlocked("\n");
        serial_release();
    }

    acpi_poweroff();
}
