// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/*
 * Static userspace helper run inside L1 Linux (`initramfs` / Alpine) to verify:
 *  1. `/dev/airlock` ioctls (`AIRLOCK_IOC_GET_API_VERSION`, `AIRLOCK_IOC_GET_CAPS`)
 *  2. Zero-conflict hardware coexistence with `/dev/kvm` (`--kvm-coexist`)
 *  3. Concurrent 64-bit paged KVM + RDTSCP torture (`--kvm-torture` / `--kvm-hold`)
 *  4. Monotonic millisecond clock helper (`--now-ms`)
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "airlock_uapi.h"

#define KVM_GUEST_MEM_BYTES   (3ULL << 20)
#define KVM_GUEST_GDT_GPA     0x000500ULL
#define KVM_GUEST_PML4_GPA    0x001000ULL
#define KVM_GUEST_PDPT_GPA    0x002000ULL
#define KVM_GUEST_PD_GPA      0x003000ULL
#define KVM_GUEST_STACK_RSP   0x00ff00ULL
#define KVM_GUEST_CODE_VA     0x010000ULL
#define KVM_GUEST_MAGIC_VA    0x200000ULL
#define KVM_MAX_CPUID_ENTRIES 512U
#define KVM_MSR_TSC_AUX       0xc0000103U
#define KVM_MAGIC_PREFIX      0xA5A5000000000000ULL
#define KVM_TSC_AUX_PREFIX    0x13370000ULL

/*
 * 64-bit guest torture loop at VA=0x10000 (`RSI = 0x200000`, `R8 = magic`,
 * `R9d = tsc_aux`, `R10 = has_rdtscp`):
 *   - Reads `[RSI]` and aborts via `out 0xee, 1` on any ASID/TLB/NPT mismatch
 *   - If `R10 != 0`, runs `RDTSCP` and aborts via `out 0xee, 2` if `ECX != R9d`
 *   - Emits `out 0xe9, 0x42` (`KVM_EXIT_IO`) to cycle VM entries/preemption
 */
static const uint8_t kvm_torture_code[] = {
    0x48, 0x8b, 0x06,             /* mov (%rsi), %rax */
    0x4c, 0x39, 0xc0,             /* cmp %r8, %rax */
    0x75, 0x16,                   /* jne fail_mem */
    0x4d, 0x85, 0xd2,             /* test %r10, %r10 */
    0x74, 0x08,                   /* je skip_rdtscp */
    0x0f, 0x01, 0xf9,             /* rdtscp */
    0x44, 0x39, 0xc9,             /* cmp %r9d, %ecx */
    0x75, 0x11,                   /* jne fail_tsc */
    /* skip_rdtscp: */
    0x66, 0xba, 0xe9, 0x00,       /* mov $0xe9, %dx */
    0xb0, 0x42,                   /* mov $0x42, %al */
    0xee,                         /* out %al, (%dx) */
    0xeb, 0xe2,                   /* jmp loop_top */
    /* fail_mem: */
    0x66, 0xba, 0xee, 0x00,       /* mov $0xee, %dx */
    0xb0, 0x01,                   /* mov $0x01, %al */
    0xee,                         /* out %al, (%dx) */
    0xf4,                         /* hlt */
    /* fail_tsc: */
    0x66, 0xba, 0xee, 0x00,       /* mov $0xee, %dx */
    0xb0, 0x02,                   /* mov $0x02, %al */
    0xee,                         /* out %al, (%dx) */
    0xf4,                         /* hlt */
};

static int pin_cpu_if_requested(int cpu)
{
    cpu_set_t set;

    if (cpu < 0)
        return 0;
    CPU_ZERO(&set);
    CPU_SET((unsigned int)cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        fprintf(stderr, "sched_setaffinity(cpu=%d) failed: %s\n", cpu, strerror(errno));
        return -1;
    }
    return 0;
}

static int query_rdtscp_cpuid(int kfd, struct kvm_cpuid2 **out_cpuid, int *out_has_rdtscp)
{
    size_t sz = sizeof(struct kvm_cpuid2) +
                (size_t)KVM_MAX_CPUID_ENTRIES * sizeof(struct kvm_cpuid_entry2);
    struct kvm_cpuid2 *cpuid = calloc(1, sz);
    int has_rdtscp = 0;

    if (!cpuid) {
        fprintf(stderr, "calloc(kvm_cpuid2) failed\n");
        return -1;
    }
    cpuid->nent = KVM_MAX_CPUID_ENTRIES;
    if (ioctl(kfd, KVM_GET_SUPPORTED_CPUID, cpuid) != 0) {
        fprintf(stderr, "KVM_GET_SUPPORTED_CPUID failed: %s\n", strerror(errno));
        free(cpuid);
        return -1;
    }
    for (__u32 i = 0; i < cpuid->nent; i++) {
        if (cpuid->entries[i].function == 0x80000001U &&
            (cpuid->entries[i].edx & (1U << 27))) {
            has_rdtscp = 1;
            break;
        }
    }
    *out_cpuid = cpuid;
    *out_has_rdtscp = has_rdtscp;
    return 0;
}

static void init_64bit_paging_and_gdt(uint8_t *mem, uint64_t expected_sig)
{
    uint64_t *pml4 = (uint64_t *)(mem + KVM_GUEST_PML4_GPA);
    uint64_t *pdpt = (uint64_t *)(mem + KVM_GUEST_PDPT_GPA);
    uint64_t *pd = (uint64_t *)(mem + KVM_GUEST_PD_GPA);
    uint64_t *gdt = (uint64_t *)(mem + KVM_GUEST_GDT_GPA);

    pml4[0] = KVM_GUEST_PDPT_GPA | 0x3ULL;
    pdpt[0] = KVM_GUEST_PD_GPA | 0x3ULL;
    pd[0] = 0x000000ULL | 0x83ULL; /* 2 MiB: [0..2 MiB) */
    pd[1] = 0x200000ULL | 0x83ULL; /* 2 MiB: [2..4 MiB) mapping VA 0x200000 */

    gdt[0] = 0ULL;
    gdt[1] = 0x00af9b000000ffffULL; /* 0x08: 64-bit code */
    gdt[2] = 0x00cf93000000ffffULL; /* 0x10: 64-bit data */
    gdt[3] = 0x00008b0000000067ULL; /* 0x18: 64-bit busy TSS */
    gdt[4] = 0ULL;

    memcpy(mem + KVM_GUEST_CODE_VA, kvm_torture_code, sizeof(kvm_torture_code));
    *(volatile uint64_t *)(mem + KVM_GUEST_MAGIC_VA) = expected_sig;
}

static void init_64bit_sregs(struct kvm_sregs *sregs)
{
    struct kvm_segment data_seg = {
        .base = 0,
        .limit = 0xffffffffU,
        .selector = 0x10,
        .type = 0x3,
        .present = 1,
        .dpl = 0,
        .db = 1,
        .s = 1,
        .l = 0,
        .g = 1,
        .avl = 0,
        .unusable = 0,
    };

    sregs->cr0 = 0x80050033ULL; /* PG | AM | WP | NE | ET | MP | PE */
    sregs->cr3 = KVM_GUEST_PML4_GPA;
    sregs->cr4 = 0x20ULL;       /* PAE */
    sregs->efer = 0x500ULL;     /* LME | LMA */

    sregs->gdt.base = KVM_GUEST_GDT_GPA;
    sregs->gdt.limit = 0x27;
    sregs->idt.base = 0;
    sregs->idt.limit = 0;

    sregs->cs = data_seg;
    sregs->cs.selector = 0x08;
    sregs->cs.type = 0xb;
    sregs->cs.db = 0;
    sregs->cs.l = 1;

    sregs->ds = data_seg;
    sregs->es = data_seg;
    sregs->ss = data_seg;
    sregs->fs = data_seg;
    sregs->gs = data_seg;

    memset(&sregs->tr, 0, sizeof(sregs->tr));
    sregs->tr.selector = 0x18;
    sregs->tr.limit = 0x67;
    sregs->tr.type = 0xb;
    sregs->tr.present = 1;

    memset(&sregs->ldt, 0, sizeof(sregs->ldt));
    sregs->ldt.type = 0x2;
    sregs->ldt.unusable = 1;
}

static int write_pidfile_atomic(const char *pidfile)
{
    char tmp[512];
    FILE *fp;

    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", pidfile, (long)getpid()) >= (int)sizeof(tmp)) {
        fprintf(stderr, "pidfile path too long: %s\n", pidfile);
        return -1;
    }
    fp = fopen(tmp, "w");
    if (!fp) {
        fprintf(stderr, "fopen(%s) failed: %s\n", tmp, strerror(errno));
        return -1;
    }
    fprintf(fp, "%ld\n", (long)getpid());
    if (fclose(fp) != 0 || rename(tmp, pidfile) != 0) {
        fprintf(stderr, "commit pidfile(%s) failed: %s\n", pidfile, strerror(errno));
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

static int run_kvm_guest_worker(int worker_id, int iters, int cpu,
                                const char *pidfile, const char *stopfile, int idle)
{
    int kfd = -1, vm_fd = -1, vcpu_fd = -1;
    int mmap_size, has_rdtscp = 0, rc = 1;
    int done = 0, pid_written = 0;
    uint8_t *mem = MAP_FAILED;
    struct kvm_run *run = MAP_FAILED;
    struct kvm_cpuid2 *cpuid = NULL;
    struct kvm_userspace_memory_region region;
    struct kvm_sregs sregs;
    struct kvm_regs regs;
    uint64_t expected_sig = KVM_MAGIC_PREFIX | (uint64_t)(uint32_t)worker_id;
    uint64_t expected_tsc_aux = KVM_TSC_AUX_PREFIX + (uint64_t)(uint32_t)worker_id;

    if (pin_cpu_if_requested(cpu) != 0)
        return 1;

    kfd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kfd < 0) {
        fprintf(stderr, "worker %d open(/dev/kvm) failed: %s\n", worker_id, strerror(errno));
        goto out;
    }
    if (query_rdtscp_cpuid(kfd, &cpuid, &has_rdtscp) != 0)
        goto out;

    vm_fd = ioctl(kfd, KVM_CREATE_VM, 0UL);
    if (vm_fd < 0) {
        fprintf(stderr, "worker %d KVM_CREATE_VM failed: %s\n", worker_id, strerror(errno));
        goto out;
    }
    (void)ioctl(vm_fd, KVM_SET_TSS_ADDR, 0xfffbd000UL);

    mem = mmap(NULL, KVM_GUEST_MEM_BYTES, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        fprintf(stderr, "worker %d mmap guest RAM failed: %s\n", worker_id, strerror(errno));
        goto out;
    }
    init_64bit_paging_and_gdt(mem, expected_sig);

    memset(&region, 0, sizeof(region));
    region.slot = 0;
    region.guest_phys_addr = 0;
    region.memory_size = KVM_GUEST_MEM_BYTES;
    region.userspace_addr = (__u64)(uintptr_t)mem;
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region) != 0) {
        fprintf(stderr, "worker %d KVM_SET_USER_MEMORY_REGION failed: %s\n",
                worker_id, strerror(errno));
        goto out;
    }

    vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0UL);
    if (vcpu_fd < 0) {
        fprintf(stderr, "worker %d KVM_CREATE_VCPU failed: %s\n", worker_id, strerror(errno));
        goto out;
    }
    if (ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid) != 0) {
        fprintf(stderr, "worker %d KVM_SET_CPUID2 failed: %s\n", worker_id, strerror(errno));
        goto out;
    }

    mmap_size = ioctl(kfd, KVM_GET_VCPU_MMAP_SIZE, 0UL);
    if (mmap_size <= 0) {
        fprintf(stderr, "worker %d KVM_GET_VCPU_MMAP_SIZE failed: %s\n",
                worker_id, strerror(errno));
        goto out;
    }
    run = mmap(NULL, (size_t)mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
    if (run == MAP_FAILED) {
        fprintf(stderr, "worker %d mmap kvm_run failed: %s\n", worker_id, strerror(errno));
        goto out;
    }

    if (ioctl(vcpu_fd, KVM_GET_SREGS, &sregs) != 0) {
        fprintf(stderr, "worker %d KVM_GET_SREGS failed: %s\n", worker_id, strerror(errno));
        goto out;
    }
    init_64bit_sregs(&sregs);
    if (ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) != 0) {
        fprintf(stderr, "worker %d KVM_SET_SREGS failed: %s\n", worker_id, strerror(errno));
        goto out;
    }

    memset(&regs, 0, sizeof(regs));
    regs.rip = KVM_GUEST_CODE_VA;
    regs.rsp = KVM_GUEST_STACK_RSP;
    regs.rflags = 0x2ULL;
    regs.rsi = KVM_GUEST_MAGIC_VA;
    regs.r8 = expected_sig;
    regs.r9 = expected_tsc_aux;
    regs.r10 = (uint64_t)has_rdtscp;
    if (ioctl(vcpu_fd, KVM_SET_REGS, &regs) != 0) {
        fprintf(stderr, "worker %d KVM_SET_REGS failed: %s\n", worker_id, strerror(errno));
        goto out;
    }

    if (has_rdtscp) {
        struct {
            struct kvm_msrs hdr;
            struct kvm_msr_entry entry;
        } msrs;

        memset(&msrs, 0, sizeof(msrs));
        msrs.hdr.nmsrs = 1;
        msrs.entry.index = KVM_MSR_TSC_AUX;
        msrs.entry.data = expected_tsc_aux;
        if (ioctl(vcpu_fd, KVM_SET_MSRS, &msrs) != 1) {
            fprintf(stderr, "worker %d KVM_SET_MSRS(MSR_TSC_AUX) failed: %s\n",
                    worker_id, strerror(errno));
            goto out;
        }
    }

    for (;;) {
        if (ioctl(vcpu_fd, KVM_RUN, 0UL) < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "worker %d iter %d KVM_RUN failed: %s\n",
                    worker_id, done, strerror(errno));
            goto out;
        }

        if (run->exit_reason == KVM_EXIT_INTR)
            continue;

        if (run->exit_reason == KVM_EXIT_IO) {
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == 0xe9) {
                done++;
                if (stopfile) {
                    if (done >= 10 && pidfile && !pid_written) {
                        if (write_pidfile_atomic(pidfile) != 0)
                            goto out;
                        pid_written = 1;
                    }
                    if (access(stopfile, F_OK) == 0)
                        break;
                    if (idle && (!pidfile || pid_written)) {
                        while (access(stopfile, F_OK) != 0)
                            usleep(10000);
                        break;
                    }
                    if ((done & 15) == 0)
                        usleep(500);
                } else if (done >= iters) {
                    break;
                }
                continue;
            }
            if (run->io.direction == KVM_EXIT_IO_OUT && run->io.port == 0xee) {
                struct kvm_regs eregs;
                uint8_t code = *((const uint8_t *)run + run->io.data_offset);

                memset(&eregs, 0, sizeof(eregs));
                (void)ioctl(vcpu_fd, KVM_GET_REGS, &eregs);
                if (code == 1) {
                    fprintf(stderr,
                            "worker %d iter %d MEM_MISMATCH at VA=0x200000: got=0x%llx exp=0x%llx\n",
                            worker_id, done,
                            (unsigned long long)eregs.rax,
                            (unsigned long long)eregs.r8);
                } else if (code == 2) {
                    fprintf(stderr,
                            "worker %d iter %d TSC_AUX_MISMATCH: got=0x%llx exp=0x%llx\n",
                            worker_id, done,
                            (unsigned long long)(eregs.rcx & 0xffffffffULL),
                            (unsigned long long)(eregs.r9 & 0xffffffffULL));
                } else {
                    fprintf(stderr, "worker %d iter %d unexpected guest abort code=%u\n",
                            worker_id, done, code);
                }
                goto out;
            }
        }

        {
            struct kvm_regs eregs;

            memset(&eregs, 0, sizeof(eregs));
            (void)ioctl(vcpu_fd, KVM_GET_REGS, &eregs);
            fprintf(stderr, "worker %d iter %d unexpected KVM exit reason=%u rip=0x%llx\n",
                    worker_id, done, run->exit_reason, (unsigned long long)eregs.rip);
        }
        goto out;
    }

    rc = 0;

out:
    if (run != MAP_FAILED)
        munmap(run, (size_t)mmap_size);
    if (vcpu_fd >= 0)
        close(vcpu_fd);
    if (mem != MAP_FAILED)
        munmap(mem, KVM_GUEST_MEM_BYTES);
    if (vm_fd >= 0)
        close(vm_fd);
    free(cpuid);
    if (kfd >= 0)
        close(kfd);
    return rc;
}

static int cmd_kvm_torture(int iters, int workers, int cpu)
{
    pid_t pids[64];
    struct kvm_cpuid2 *cpuid = NULL;
    int has_rdtscp = 0;
    int kfd;

    if (iters < 1 || workers < 1 || workers > 64) {
        fprintf(stderr, "invalid --kvm-torture params: iters=%d workers=%d\n", iters, workers);
        return 1;
    }

    kfd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kfd < 0) {
        fprintf(stderr, "open(/dev/kvm) failed: %s\n", strerror(errno));
        return 1;
    }
    if (query_rdtscp_cpuid(kfd, &cpuid, &has_rdtscp) != 0) {
        close(kfd);
        return 1;
    }
    free(cpuid);
    close(kfd);

    fflush(stdout);
    for (int i = 0; i < workers; i++) {
        pid_t pid = fork();

        if (pid < 0) {
            fprintf(stderr, "fork(%d) failed: %s\n", i, strerror(errno));
            for (int j = 0; j < i; j++)
                (void)waitpid(pids[j], NULL, 0);
            return 1;
        }
        if (pid == 0)
            _exit(run_kvm_guest_worker(i + 1, iters, cpu, NULL, NULL, 0));
        pids[i] = pid;
    }

    for (int i = 0; i < workers; i++) {
        int status = 0;

        if (waitpid(pids[i], &status, 0) != pids[i]) {
            fprintf(stderr, "waitpid(%d) failed: %s\n", i, strerror(errno));
            return 1;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "KVM torture worker %d failed (status=0x%x)\n", i + 1, status);
            for (int j = i + 1; j < workers; j++)
                (void)waitpid(pids[j], NULL, 0);
            return 1;
        }
    }

    printf("KVM_TORTURE_OK workers=%d iters=%d cpu=%d rdtscp=%d\n",
           workers, iters, cpu, has_rdtscp);
    return 0;
}

static int cmd_kvm_hold(const char *pidfile, const char *stopfile, int idle)
{
    if (run_kvm_guest_worker(99, 0, 0, pidfile, stopfile, idle) != 0)
        return 1;
    printf("KVM_HOLD_OK\n");
    return 0;
}

static int cmd_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        fprintf(stderr, "clock_gettime failed: %s\n", strerror(errno));
        return 1;
    }
    printf("%llu\n",
           (unsigned long long)ts.tv_sec * 1000ULL +
           (unsigned long long)ts.tv_nsec / 1000000ULL);
    return 0;
}

int main(int argc, char **argv)
{
    int check_kvm = 0;

    if (argc > 1 && strcmp(argv[1], "--now-ms") == 0)
        return cmd_now_ms();

    if (argc > 1 && strcmp(argv[1], "--kvm-torture") == 0) {
        int iters = (argc > 2) ? atoi(argv[2]) : 400;
        int workers = (argc > 3) ? atoi(argv[3]) : 4;
        int cpu = (argc > 4) ? atoi(argv[4]) : 0;

        return cmd_kvm_torture(iters, workers, cpu);
    }

    if (argc > 1 && strcmp(argv[1], "--kvm-hold") == 0) {
        int idle = (argc > 4 && strcmp(argv[4], "--idle") == 0);

        if (argc < 4) {
            fprintf(stderr, "Usage: %s --kvm-hold <pidfile> <stopfile> [--idle]\n", argv[0]);
            return 1;
        }
        return cmd_kvm_hold(argv[2], argv[3], idle);
    }

    check_kvm = (argc > 1 && strcmp(argv[1], "--kvm-coexist") == 0);
    int afd = open("/dev/airlock", O_RDWR | O_CLOEXEC);
    __u32 ver = 0, caps = 0;

    if (afd < 0) {
        fprintf(stderr, "open(/dev/airlock) failed: %s\n", strerror(errno));
        return 1;
    }
    if (ioctl(afd, AIRLOCK_IOC_GET_API_VERSION, &ver) != 0) {
        fprintf(stderr, "ioctl(AIRLOCK_IOC_GET_API_VERSION) failed: %s\n", strerror(errno));
        close(afd);
        return 1;
    }
    if (ver != AIRLOCK_API_VERSION) {
        fprintf(stderr, "unexpected API version %u (expected %u)\n", ver, AIRLOCK_API_VERSION);
        close(afd);
        return 1;
    }
    if (ioctl(afd, AIRLOCK_IOC_GET_CAPS, &caps) != 0) {
        fprintf(stderr, "ioctl(AIRLOCK_IOC_GET_CAPS) failed: %s\n", strerror(errno));
        close(afd);
        return 1;
    }
    {
        __u32 svm_ok = (caps & (AIRLOCK_CAP_SVM | AIRLOCK_CAP_NPT)) ==
                       (AIRLOCK_CAP_SVM | AIRLOCK_CAP_NPT);
        __u32 vmx_ok = (caps & (AIRLOCK_CAP_VMX | AIRLOCK_CAP_EPT)) ==
                       (AIRLOCK_CAP_VMX | AIRLOCK_CAP_EPT);
        if (!svm_ok && !vmx_ok) {
            fprintf(stderr, "missing SVM+NPT or VMX+EPT caps: got 0x%x\n", caps);
            close(afd);
            return 1;
        }
    }

    if (check_kvm) {
        int kfd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
        int vm_fd, vcpu_fd;
        __u32 caps2 = 0;

        if (kfd < 0) {
            fprintf(stderr, "open(/dev/kvm) failed: %s\n", strerror(errno));
            close(afd);
            return 1;
        }
        vm_fd = ioctl(kfd, KVM_CREATE_VM, 0UL);
        if (vm_fd < 0) {
            fprintf(stderr, "ioctl(KVM_CREATE_VM) failed while airlock.ko loaded: %s\n",
                    strerror(errno));
            close(kfd);
            close(afd);
            return 1;
        }
        vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0UL);
        if (vcpu_fd < 0) {
            fprintf(stderr, "ioctl(KVM_CREATE_VCPU) failed while airlock.ko loaded: %s\n",
                    strerror(errno));
            close(vm_fd);
            close(kfd);
            close(afd);
            return 1;
        }
        if (ioctl(afd, AIRLOCK_IOC_GET_CAPS, &caps2) != 0 || caps2 != caps) {
            fprintf(stderr, "airlock ioctl failed while KVM VM active\n");
            close(vcpu_fd);
            close(vm_fd);
            close(kfd);
            close(afd);
            return 1;
        }
        close(vcpu_fd);
        close(vm_fd);
        close(kfd);
        printf("AIRLOCK_KVM_COEXIST_OK ver=%u caps=0x%x\n", ver, caps);
    } else {
        printf("AIRLOCK_IOCTL_OK ver=%u caps=0x%x\n", ver, caps);
    }

    close(afd);
    return 0;
}
