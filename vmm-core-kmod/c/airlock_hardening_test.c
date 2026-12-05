// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/*
 * Adversarial Ring-0 hardening test binary executed inside L1 Linux against `/dev/airlock`.
 *
 * Usage: airlock-hardening-test <path-to-vmm-core-motor.cwasm>
 */

#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/kcov.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "airlock_uapi.h"

#define PAGE_SIZE_4K        4096ULL
#define SHM_MAP_BYTES       53248ULL
#define TEST_RAM_BYTES      (16ULL << 20)
#define CHURN_RAM_BYTES     (4ULL << 20)
#define MAX_CWASM_BYTES     (16ULL << 20)
#define MAX_PAYLOAD_BYTES   (512ULL << 20)
#define CHURN_CHILDREN      5
#define KCOV_COVER_WORDS    (64UL << 10)
#define KCOV_REMOTE_INST_ID 0x42ULL

/* Byte offsets verified by `vmm_core::host::test::test_bridge_shm_abi_offsets`. */
#define SHM_OFF_CONFIG_READY 0U
#define SHM_OFF_SHUTDOWN_REQ 4U
#define SHM_OFF_RAM_LOCK     8U
#define SHM_OFF_MSIX_LOCK    12U
#define SHM_OFF_BOOT_INFO    16U
#define BOOT_OFF_NUM_CPUS    0U
#define BOOT_OFF_EXEC_TYPE   4U
#define BOOT_OFF_MEM_SIZE    8U
#define SHM_OFF_C2I_LOCK     18384U
#define SHM_OFF_C2I_HEAD     18388U
#define SHM_OFF_C2I_TAIL     18392U
#define SHM_OFF_I2C_LOCK     34784U
#define SHM_OFF_I2C_HEAD     34788U
#define SHM_OFF_I2C_TAIL     34792U
#define SHM_OFF_I2C_ENTRIES  34800U

#define IO_MSG_VIRTIO_IRQ    1U
#define IO_MSG_SERIAL_RX     2U

#define failf(fmt, ...)                                                         \
    do {                                                                        \
        fprintf(stderr, "airlock-hardening-test FAIL (%s:%d): " fmt "\n",       \
                __func__, __LINE__, ##__VA_ARGS__);                             \
        exit(1);                                                                \
    } while (0)

static void shm_store_u32(void *shm, size_t off, uint32_t val, int memorder)
{
    uint32_t *ptr = (uint32_t *)((uint8_t *)shm + off);
    __atomic_store_n(ptr, val, memorder);
}

static void shm_write_boot_info(void *shm, uint32_t num_cpus, uint32_t exec_type, uint64_t mem_size)
{
    uint8_t *boot = (uint8_t *)shm + SHM_OFF_BOOT_INFO;
    memcpy(boot + BOOT_OFF_NUM_CPUS, &num_cpus, sizeof(num_cpus));
    memcpy(boot + BOOT_OFF_EXEC_TYPE, &exec_type, sizeof(exec_type));
    memcpy(boot + BOOT_OFF_MEM_SIZE, &mem_size, sizeof(mem_size));
}

static void init_valid_shm(void *shm, uint32_t num_cpus, uint64_t mem_size)
{
    memset(shm, 0, SHM_MAP_BYTES);
    shm_write_boot_info(shm, num_cpus, 0U, mem_size);
    shm_store_u32(shm, SHM_OFF_CONFIG_READY, 1U, __ATOMIC_RELEASE);
}

static int alloc_memfd_mmap(size_t size, int *out_fd, void **out_ptr)
{
    int fd = memfd_create("airlock-hardening", MFD_CLOEXEC);
    void *ptr;

    if (fd < 0)
        return -errno;
    if (ftruncate(fd, (off_t)size) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        int e = errno;
        close(fd);
        return -e;
    }
    *out_fd = fd;
    *out_ptr = ptr;
    return 0;
}

static uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        failf("clock_gettime failed: %s", strerror(errno));
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void expect_create_fails(int afd, const struct airlock_create_vm *req,
                                int expected_errno, const char *label)
{
    int saved_errno;
    int rc;

    errno = 0;
    rc = ioctl(afd, AIRLOCK_IOC_CREATE_VM, req);
    saved_errno = errno;
    if (rc >= 0) {
        close(rc);
        failf("%s unexpectedly succeeded (vm_fd=%d)", label, rc);
    }
    if (expected_errno != 0 && saved_errno != expected_errno) {
        failf("%s failed with errno=%d (%s), expected errno=%d (%s)",
              label, saved_errno, strerror(saved_errno),
              expected_errno, strerror(expected_errno));
    }
}

/*
 * Builds a minimal little-endian 64-bit ELF with:
 *   - `.text` containing one clean function `[0..1)` (`ret` = 0xc3)
 *   - an uncovered gap `[1..8)` smuggling SSE opcode `addps %xmm1, %xmm0` (`0x0f 0x58 0xc1`)
 */
static size_t build_smuggled_sse_gap_elf(uint8_t *buf, size_t cap)
{
    static const char shstrtab[] = "\0.shstrtab\0.text\0.symtab\0.strtab\0";
    static const char strtab[] = "\0fn_clean\0";
    static const uint8_t text_bytes[8] = {
        0xc3,                   /* [0..1): fn_clean (ret) */
        0x0f, 0x58, 0xc1,       /* [1..4): gap smuggled addps xmm0, xmm1 */
        0x90, 0x90, 0x90, 0xc3  /* [4..8): padding */
    };
    const size_t shstr_off = sizeof(Elf64_Ehdr);
    const size_t text_off = shstr_off + sizeof(shstrtab);
    const size_t strtab_off = text_off + sizeof(text_bytes);
    const size_t symtab_off = strtab_off + sizeof(strtab);
    const size_t shdrs_off = symtab_off + 2 * sizeof(Elf64_Sym);
    const size_t total = shdrs_off + 5 * sizeof(Elf64_Shdr);
    Elf64_Ehdr ehdr;
    Elf64_Sym syms[2];
    Elf64_Shdr shdrs[5];

    if (cap < total)
        failf("ELF buffer too small (%zu < %zu)", cap, total);
    memset(buf, 0, total);

    memset(&ehdr, 0, sizeof(ehdr));
    memcpy(ehdr.e_ident, ELFMAG, SELFMAG);
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
    ehdr.e_ident[EI_VERSION] = EV_CURRENT;
    ehdr.e_type = ET_DYN;
    ehdr.e_machine = EM_X86_64;
    ehdr.e_version = EV_CURRENT;
    ehdr.e_shoff = shdrs_off;
    ehdr.e_ehsize = sizeof(Elf64_Ehdr);
    ehdr.e_shentsize = sizeof(Elf64_Shdr);
    ehdr.e_shnum = 5;
    ehdr.e_shstrndx = 1;
    memcpy(buf, &ehdr, sizeof(ehdr));

    memcpy(buf + shstr_off, shstrtab, sizeof(shstrtab));
    memcpy(buf + text_off, text_bytes, sizeof(text_bytes));
    memcpy(buf + strtab_off, strtab, sizeof(strtab));

    memset(syms, 0, sizeof(syms));
    syms[1].st_name = 1; /* "fn_clean" */
    syms[1].st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    syms[1].st_shndx = 2; /* .text */
    syms[1].st_value = 0;
    syms[1].st_size = 1;
    memcpy(buf + symtab_off, syms, sizeof(syms));

    memset(shdrs, 0, sizeof(shdrs));
    /* [1] .shstrtab */
    shdrs[1].sh_name = 1;
    shdrs[1].sh_type = SHT_STRTAB;
    shdrs[1].sh_offset = shstr_off;
    shdrs[1].sh_size = sizeof(shstrtab);
    shdrs[1].sh_addralign = 1;
    /* [2] .text */
    shdrs[2].sh_name = 11;
    shdrs[2].sh_type = SHT_PROGBITS;
    shdrs[2].sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    shdrs[2].sh_offset = text_off;
    shdrs[2].sh_size = sizeof(text_bytes);
    shdrs[2].sh_addralign = 16;
    /* [3] .symtab */
    shdrs[3].sh_name = 17;
    shdrs[3].sh_type = SHT_SYMTAB;
    shdrs[3].sh_offset = symtab_off;
    shdrs[3].sh_size = sizeof(syms);
    shdrs[3].sh_link = 4;
    shdrs[3].sh_entsize = sizeof(Elf64_Sym);
    shdrs[3].sh_addralign = 8;
    /* [4] .strtab */
    shdrs[4].sh_name = 25;
    shdrs[4].sh_type = SHT_STRTAB;
    shdrs[4].sh_offset = strtab_off;
    shdrs[4].sh_size = sizeof(strtab);
    shdrs[4].sh_addralign = 1;
    memcpy(buf + shdrs_off, shdrs, sizeof(shdrs));

    return total;
}

static void test_phase_a_cap_sys_admin(int afd, const struct airlock_create_vm *valid_req)
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0)
        failf("fork failed: %s", strerror(errno));
    if (pid == 0) {
        __u32 ver = 0, caps = 0;
        int rc;

        if (setresgid(65534, 65534, 65534) != 0)
            _exit(2);
        if (setresuid(65534, 65534, 65534) != 0)
            _exit(3);
        if (ioctl(afd, AIRLOCK_IOC_GET_API_VERSION, &ver) != 0 || ver != AIRLOCK_API_VERSION)
            _exit(4);
        if (ioctl(afd, AIRLOCK_IOC_GET_CAPS, &caps) != 0 || caps == 0)
            _exit(5);
        errno = 0;
        rc = ioctl(afd, AIRLOCK_IOC_CREATE_VM, valid_req);
        if (rc >= 0 || errno != EPERM) {
            if (rc >= 0)
                close(rc);
            _exit(6);
        }
        _exit(0);
    }

    if (waitpid(pid, &status, 0) != pid)
        failf("waitpid failed: %s", strerror(errno));
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        failf("unprivileged CAP_SYS_ADMIN child failed (status=0x%x)", status);
    printf("HARDENING_CAP_OK\n");
    fflush(stdout);
}

static void test_phase_b_malformed_ioctls(int afd,
                                        const struct airlock_create_vm *base_req,
                                        int devnull_fd)
{
    struct airlock_create_vm r;
    uint8_t *bad_cwasm_page;
    uint8_t *sse_elf_page;
    size_t sse_elf_len;
    int garbage_fd = -1, sse_fd = -1;
    void *garbage_map = NULL, *sse_map = NULL;
    int rc, e;

    /* NULL pointers & invalid ioctl cmd */
    errno = 0;
    rc = ioctl(afd, AIRLOCK_IOC_GET_API_VERSION, NULL);
    e = errno;
    if (rc != -1 || e != EFAULT)
        failf("GET_API_VERSION(NULL) rc=%d errno=%d", rc, e);

    errno = 0;
    rc = ioctl(afd, AIRLOCK_IOC_GET_CAPS, NULL);
    e = errno;
    if (rc != -1 || e != EFAULT)
        failf("GET_CAPS(NULL) rc=%d errno=%d", rc, e);

    expect_create_fails(afd, NULL, EFAULT, "CREATE_VM(NULL)");

    errno = 0;
    rc = ioctl(afd, _IO(AIRLOCK_IOCTL_MAGIC, 0x7f), 0UL);
    e = errno;
    if (rc != -1 || e != ENOTTY)
        failf("invalid ioctl cmd rc=%d errno=%d", rc, e);

    /* Non-zero reserved field */
    r = *base_req;
    r._reserved0 = 1;
    expect_create_fails(afd, &r, EINVAL, "nonzero _reserved0");

    /* shm_uaddr / shm_size checks */
    r = *base_req;
    r.shm_uaddr += 1;
    expect_create_fails(afd, &r, EINVAL, "unaligned shm_uaddr");

    r = *base_req;
    r.shm_size += 1;
    expect_create_fails(afd, &r, EINVAL, "unaligned shm_size");

    r = *base_req;
    r.shm_size = PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "undersized shm_size");

    r = *base_req;
    r.shm_size = (16ULL << 20) + PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "oversized shm_size");

    r = *base_req;
    r.shm_uaddr = (~0ULL) - (PAGE_SIZE_4K - 1ULL);
    r.shm_size = SHM_MAP_BYTES;
    expect_create_fails(afd, &r, EINVAL, "wrapping shm range");

    r = *base_req;
    r.shm_uaddr = 0x10000ULL;
    expect_create_fails(afd, &r, EFAULT, "unmapped shm_uaddr");

    r = *base_req;
    r.shm_uaddr = 0xffff888000000000ULL;
    expect_create_fails(afd, &r, 0, "kernel shm_uaddr");

    /* ram_uaddr / ram_size checks */
    r = *base_req;
    r.ram_uaddr += 1;
    expect_create_fails(afd, &r, EINVAL, "unaligned ram_uaddr");

    r = *base_req;
    r.ram_size = (2ULL << 20);
    expect_create_fails(afd, &r, EINVAL, "undersized ram_size");

    r = *base_req;
    r.ram_size = (64ULL << 30) + PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "oversized ram_size");

    r = *base_req;
    r.ram_uaddr = (~0ULL) - (PAGE_SIZE_4K - 1ULL);
    r.ram_size = TEST_RAM_BYTES;
    expect_create_fails(afd, &r, EINVAL, "wrapping ram range");

    r = *base_req;
    r.ram_uaddr = 0xffff888000000000ULL;
    r.ram_size = (64ULL << 30);
    expect_create_fails(afd, &r, EFAULT, "kernel 64G ram_uaddr");

    /* payload_uaddr / payload_size checks */
    r = *base_req;
    r.payload_uaddr = r.ram_uaddr + 1;
    r.payload_size = PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "unaligned payload_uaddr");

    r = *base_req;
    r.payload_uaddr = r.ram_uaddr;
    r.payload_size = MAX_PAYLOAD_BYTES + PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "oversized payload_size");

    r = *base_req;
    r.payload_uaddr = (~0ULL) - (PAGE_SIZE_4K - 1ULL);
    r.payload_size = 8192ULL;
    expect_create_fails(afd, &r, EINVAL, "wrapping payload range");

    /* cwasm_uaddr / cwasm_size checks when cwasm_fd < 0 */
    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = 0;
    r.cwasm_size = PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "null cwasm_uaddr");

    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = base_req->ram_uaddr;
    r.cwasm_size = 0;
    expect_create_fails(afd, &r, EINVAL, "zero cwasm_size");

    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = base_req->ram_uaddr;
    r.cwasm_size = MAX_CWASM_BYTES + 1ULL;
    expect_create_fails(afd, &r, EINVAL, "oversized cwasm_size");

    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = (~0ULL) - 1023ULL;
    r.cwasm_size = PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "wrapping cwasm range");

    /* eventfd validation */
    r = *base_req;
    r.c2i_eventfd = -1;
    expect_create_fails(afd, &r, EBADF, "bad c2i_eventfd");

    r = *base_req;
    r.c2i_eventfd = devnull_fd;
    expect_create_fails(afd, &r, EINVAL, "non-eventfd c2i_eventfd");

    r = *base_req;
    r.i2c_eventfd = -1;
    expect_create_fails(afd, &r, EBADF, "bad i2c_eventfd");

    r = *base_req;
    r.i2c_eventfd = devnull_fd;
    expect_create_fails(afd, &r, EINVAL, "non-eventfd i2c_eventfd");

    /* kernel_fd / initramfs_fd / cwasm_fd validation */
    r = *base_req;
    r.cwasm_fd = 99999;
    expect_create_fails(afd, &r, EBADF, "bad cwasm_fd");

    r = *base_req;
    r.cwasm_fd = devnull_fd;
    expect_create_fails(afd, &r, EINVAL, "non-regular cwasm_fd");

    r = *base_req;
    r.kernel_fd = devnull_fd;
    expect_create_fails(afd, &r, EINVAL, "non-regular kernel_fd");

    r = *base_req;
    r.initramfs_fd = devnull_fd;
    expect_create_fails(afd, &r, EINVAL, "non-regular initramfs_fd");

    /* Garbage .cwasm (via cwasm_uaddr and cwasm_fd) */
    if (alloc_memfd_mmap(PAGE_SIZE_4K, &garbage_fd, &garbage_map) != 0)
        failf("alloc garbage memfd failed");
    bad_cwasm_page = (uint8_t *)garbage_map;
    memcpy(bad_cwasm_page, "NOT_AN_ELF_CWASM", 16);

    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = (uint64_t)(uintptr_t)bad_cwasm_page;
    r.cwasm_size = PAGE_SIZE_4K;
    expect_create_fails(afd, &r, EINVAL, "garbage user .cwasm");

    r = *base_req;
    r.cwasm_fd = garbage_fd;
    expect_create_fails(afd, &r, EINVAL, "garbage fd .cwasm");

    /* Synthetic ELF with SSE opcode (`0x0f 0x58 0xc1`) smuggled in `.text` gap */
    if (alloc_memfd_mmap(PAGE_SIZE_4K, &sse_fd, &sse_map) != 0)
        failf("alloc sse_elf memfd failed");
    sse_elf_page = (uint8_t *)sse_map;
    sse_elf_len = build_smuggled_sse_gap_elf(sse_elf_page, PAGE_SIZE_4K);

    r = *base_req;
    r.cwasm_fd = -1;
    r.cwasm_uaddr = (uint64_t)(uintptr_t)sse_elf_page;
    r.cwasm_size = sse_elf_len;
    expect_create_fails(afd, &r, EINVAL, "smuggled SSE gap ELF (user)");

    if (ftruncate(sse_fd, (off_t)sse_elf_len) != 0)
        failf("ftruncate(sse_fd) failed: %s", strerror(errno));
    r = *base_req;
    r.cwasm_fd = sse_fd;
    expect_create_fails(afd, &r, EINVAL, "smuggled SSE gap ELF (fd)");

    munmap(garbage_map, PAGE_SIZE_4K);
    close(garbage_fd);
    munmap(sse_map, PAGE_SIZE_4K);
    close(sse_fd);

    printf("HARDENING_IOCTL_OK\n");
    fflush(stdout);
}

static void test_phase_c1_lock_dos(int afd, void *shm, const struct airlock_create_vm *req)
{
    uint64_t t0, elapsed;
    uint64_t kick = 1;
    int vm_fd;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };

    init_valid_shm(shm, 1U, req->ram_size);
    shm_store_u32(shm, SHM_OFF_C2I_LOCK, 1U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_I2C_LOCK, 1U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_RAM_LOCK, 1U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_MSIX_LOCK, 1U, __ATOMIC_RELEASE);

    t0 = now_ms();
    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, req);
    if (vm_fd >= 0) {
        if (write(req->i2c_eventfd, &kick, sizeof(kick)) != (ssize_t)sizeof(kick) &&
            errno != EAGAIN) {
            failf("write(i2c_eventfd) failed: %s", strerror(errno));
        }
        nanosleep(&ts, NULL);
        close(vm_fd);
    }
    elapsed = now_ms() - t0;

    shm_store_u32(shm, SHM_OFF_C2I_LOCK, 0U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_I2C_LOCK, 0U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_RAM_LOCK, 0U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_MSIX_LOCK, 0U, __ATOMIC_RELEASE);

    if (elapsed > 8000ULL)
        failf("poisoned BridgeShm lock DoS test took too long: %llums",
              (unsigned long long)elapsed);

    printf("HARDENING_LOCK_DOS_OK vm_fd=%d elapsed_ms=%llu\n",
           vm_fd >= 0 ? 1 : 0, (unsigned long long)elapsed);
    fflush(stdout);
}

struct storm_ctx {
    void *shm;
    int stop;
};

static void *ring_storm_thread(void *arg)
{
    struct storm_ctx *ctx = (struct storm_ctx *)arg;
    uint32_t iter = 0;

    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        uint8_t *slot0 = (uint8_t *)ctx->shm + SHM_OFF_I2C_ENTRIES;
        uint32_t weird_head = (iter & 1U) ? 0xffffffffU : 0x80000000U;
        uint32_t weird_tail = (iter & 2U) ? 0U : 0x7fffffffU;
        uint32_t bad_msg = (iter & 1U) ? IO_MSG_VIRTIO_IRQ : IO_MSG_SERIAL_RX;
        uint16_t bad_qid = 0xffffU;
        uint64_t bad_dev = (iter & 4U) ? 0xffffULL : 0ULL;

        memcpy(slot0, &bad_msg, sizeof(bad_msg));
        memcpy(slot0 + 6, &bad_qid, sizeof(bad_qid));
        memcpy(slot0 + 8, &bad_dev, sizeof(bad_dev));

        shm_store_u32(ctx->shm, SHM_OFF_C2I_HEAD, weird_head, __ATOMIC_RELAXED);
        shm_store_u32(ctx->shm, SHM_OFF_C2I_TAIL, weird_tail, __ATOMIC_RELAXED);
        shm_store_u32(ctx->shm, SHM_OFF_I2C_HEAD, weird_head, __ATOMIC_RELAXED);
        shm_store_u32(ctx->shm, SHM_OFF_I2C_TAIL, weird_tail, __ATOMIC_RELAXED);

        /* TOCTOU mutation against `boot_info` fields after snapshot */
        shm_write_boot_info(ctx->shm, 9999U, 99U, ~0ULL);
        shm_store_u32(ctx->shm, SHM_OFF_CONFIG_READY, (iter & 1U), __ATOMIC_RELAXED);

        iter++;
    }
    return NULL;
}

static void test_phase_c2_ring_toctou_storm(int afd, void *shm,
                                            const struct airlock_create_vm *req)
{
    struct storm_ctx ctx;
    pthread_t th;
    int vm_fd;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L }; /* 10ms */

    init_valid_shm(shm, 1U, req->ram_size);
    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, req);
    if (vm_fd < 0)
        failf("CREATE_VM failed for C2 ring storm: %s", strerror(errno));

    ctx.shm = shm;
    ctx.stop = 0;
    if (pthread_create(&th, NULL, ring_storm_thread, &ctx) != 0)
        failf("pthread_create failed: %s", strerror(errno));

    for (int i = 0; i < 15; i++) {
        uint64_t kick = 1;
        uint64_t drain = 0;

        if (write(req->i2c_eventfd, &kick, sizeof(kick)) != (ssize_t)sizeof(kick) &&
            errno != EAGAIN) {
            failf("write(i2c_eventfd) failed: %s", strerror(errno));
        }
        (void)read(req->c2i_eventfd, &drain, sizeof(drain));
        nanosleep(&ts, NULL);
    }

    __atomic_store_n(&ctx.stop, 1, __ATOMIC_RELEASE);
    pthread_join(th, NULL);
    close(vm_fd);

    printf("HARDENING_RING_STORM_OK\n");
    fflush(stdout);
}

static void run_trunc_sigkill_child(int afd, int cwasm_fd, int ready_fd, int variant)
{
    int shm_fd = -1, ram_fd = -1, c2i_efd = -1, i2c_efd = -1;
    void *shm = NULL, *ram = NULL;
    struct airlock_create_vm req;
    int vm_fd;
    uint8_t ready = 1;

    if (alloc_memfd_mmap(SHM_MAP_BYTES, &shm_fd, &shm) != 0)
        _exit(10);
    if (alloc_memfd_mmap(CHURN_RAM_BYTES, &ram_fd, &ram) != 0)
        _exit(11);
    init_valid_shm(shm, 1U, CHURN_RAM_BYTES);

    c2i_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    i2c_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (c2i_efd < 0 || i2c_efd < 0)
        _exit(12);

    memset(&req, 0, sizeof(req));
    req.shm_uaddr = (uint64_t)(uintptr_t)shm;
    req.shm_size = SHM_MAP_BYTES;
    req.ram_uaddr = (uint64_t)(uintptr_t)ram;
    req.ram_size = CHURN_RAM_BYTES;
    req.c2i_eventfd = c2i_efd;
    req.i2c_eventfd = i2c_efd;
    req.kernel_fd = -1;
    req.initramfs_fd = -1;
    req.cwasm_fd = cwasm_fd;

    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, &req);
    if (vm_fd < 0)
        _exit(13);

    if (write(ready_fd, &ready, 1) != 1)
        _exit(14);
    close(ready_fd);

    for (;;) {
        uint64_t kick = 1;
        uint8_t *slot = (uint8_t *)shm + SHM_OFF_I2C_ENTRIES;
        uint32_t msg_type = IO_MSG_SERIAL_RX;

        memcpy(slot, &msg_type, sizeof(msg_type));
        shm_store_u32(shm, SHM_OFF_I2C_HEAD, 1U, __ATOMIC_RELEASE);
        shm_store_u32(shm, SHM_OFF_I2C_TAIL, 0U, __ATOMIC_RELAXED);
        (void)write(i2c_efd, &kick, sizeof(kick));

        if ((variant % 3) == 0) {
            (void)ftruncate(ram_fd, 0);
        } else if ((variant % 3) == 1) {
            (void)fallocate(ram_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                            0, (off_t)CHURN_RAM_BYTES);
        } else {
            (void)fallocate(ram_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                            0, (off_t)(CHURN_RAM_BYTES / 2));
            (void)ftruncate(ram_fd, 0);
        }
        if (ram != NULL) {
            (void)munmap(ram, CHURN_RAM_BYTES);
            ram = NULL;
        }
        struct timespec pause_ts = { .tv_sec = 0, .tv_nsec = 2000000L }; /* 2ms */
        nanosleep(&pause_ts, NULL);
    }
}

static void test_phase_c3_trunc_punch_sigkill_churn(int afd, int cwasm_fd)
{
    pid_t pids[CHURN_CHILDREN];
    int pipefds[CHURN_CHILDREN][2];
    struct timespec kill_delay = { .tv_sec = 0, .tv_nsec = 35000000L }; /* 35ms */

    for (int i = 0; i < CHURN_CHILDREN; i++) {
        if (pipe2(pipefds[i], O_CLOEXEC) != 0)
            failf("pipe2 failed: %s", strerror(errno));
        pids[i] = fork();
        if (pids[i] < 0)
            failf("fork child %d failed: %s", i, strerror(errno));
        if (pids[i] == 0) {
            close(pipefds[i][0]);
            run_trunc_sigkill_child(afd, cwasm_fd, pipefds[i][1], i);
            _exit(99);
        }
        close(pipefds[i][1]);
    }

    for (int i = 0; i < CHURN_CHILDREN; i++) {
        uint8_t b = 0;
        ssize_t r = read(pipefds[i][0], &b, 1);
        close(pipefds[i][0]);
        if (r != 1)
            failf("child %d failed before ready signal (r=%zd)", i, r);
    }

    nanosleep(&kill_delay, NULL);

    for (int i = 0; i < CHURN_CHILDREN; i++) {
        if (kill(pids[i], SIGKILL) != 0 && errno != ESRCH)
            failf("kill(%d, SIGKILL) failed: %s", pids[i], strerror(errno));
    }

    for (int i = 0; i < CHURN_CHILDREN; i++) {
        int st = 0;
        if (waitpid(pids[i], &st, 0) != pids[i])
            failf("waitpid(%d) failed: %s", pids[i], strerror(errno));
        if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL)
            failf("child %d exited unexpectedly (status=0x%x)", i, st);
    }

    printf("HARDENING_TRUNC_SIGKILL_OK\n");
    fflush(stdout);
}

static void test_phase_d_kcov_remote(int afd, void *shm, const struct airlock_create_vm *req)
{
    int kcov_fd, vm_fd;
    unsigned long *cover;
    unsigned long count;
    struct kcov_remote_arg rarg;
    uint64_t kick = 1;
    uint8_t *slot0;
    uint32_t msg_type = IO_MSG_SERIAL_RX;
    struct timespec run_ts = { .tv_sec = 0, .tv_nsec = 50000000L }; /* 50ms */

    kcov_fd = open("/sys/kernel/debug/kcov", O_RDWR | O_CLOEXEC);
    if (kcov_fd < 0) {
        if (errno == ENOENT || errno == ENODEV || errno == ENXIO) {
            printf("HARDENING_KCOV_SKIPPED errno=%d (%s)\n", errno, strerror(errno));
            fflush(stdout);
            return;
        }
        failf("open(/sys/kernel/debug/kcov) failed: %s", strerror(errno));
    }

    if (ioctl(kcov_fd, KCOV_INIT_TRACE, (unsigned long)KCOV_COVER_WORDS) != 0)
        failf("KCOV_INIT_TRACE failed: %s", strerror(errno));

    cover = (unsigned long *)mmap(NULL, KCOV_COVER_WORDS * sizeof(unsigned long),
                                  PROT_READ | PROT_WRITE, MAP_SHARED, kcov_fd, 0);
    if (cover == MAP_FAILED)
        failf("mmap(/sys/kernel/debug/kcov) failed: %s", strerror(errno));

    init_valid_shm(shm, 1U, req->ram_size);

    memset(&rarg, 0, sizeof(rarg));
    rarg.trace_mode = KCOV_TRACE_PC;
    rarg.area_size = (uint32_t)KCOV_COVER_WORDS;
    rarg.num_handles = 0;
    rarg.common_handle = kcov_remote_handle(KCOV_SUBSYSTEM_COMMON, KCOV_REMOTE_INST_ID);
    if (ioctl(kcov_fd, KCOV_REMOTE_ENABLE, &rarg) != 0)
        failf("KCOV_REMOTE_ENABLE failed: %s", strerror(errno));

    __atomic_store_n(&cover[0], 0UL, __ATOMIC_RELAXED);

    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, req);
    if (vm_fd < 0)
        failf("AIRLOCK_IOC_CREATE_VM failed during KCOV remote test: %s", strerror(errno));

    slot0 = (uint8_t *)shm + SHM_OFF_I2C_ENTRIES;
    memcpy(slot0, &msg_type, sizeof(msg_type));
    shm_store_u32(shm, SHM_OFF_I2C_HEAD, 1U, __ATOMIC_RELEASE);
    shm_store_u32(shm, SHM_OFF_I2C_TAIL, 0U, __ATOMIC_RELAXED);
    if (write(req->i2c_eventfd, &kick, sizeof(kick)) != (ssize_t)sizeof(kick) &&
        errno != EAGAIN) {
        failf("write(i2c_eventfd) failed: %s", strerror(errno));
    }

    nanosleep(&run_ts, NULL);

    /* Joining kthreads runs `kcov_remote_stop()` and flushes PCs before `KCOV_DISABLE`. */
    close(vm_fd);

    if (ioctl(kcov_fd, KCOV_DISABLE, 0UL) != 0)
        failf("KCOV_DISABLE failed: %s", strerror(errno));

    count = __atomic_load_n(&cover[0], __ATOMIC_RELAXED);
    if (count == 0UL)
        failf("KCOV_REMOTE_ENABLE collected 0 PCs from airlock kthreads");

    printf("HARDENING_KCOV_OK count=%lu\n", count);
    fflush(stdout);

    munmap(cover, KCOV_COVER_WORDS * sizeof(unsigned long));
    close(kcov_fd);
}

int main(int argc, char **argv)
{
    const char *cwasm_path;
    int afd, cwasm_fd, devnull_fd;
    int shm_fd = -1, ram_fd = -1, c2i_efd = -1, i2c_efd = -1;
    void *shm = NULL, *ram = NULL;
    struct airlock_create_vm base_req;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <vmm-core-motor.cwasm>\n", argv[0]);
        return 2;
    }
    cwasm_path = argv[1];

    afd = open("/dev/airlock", O_RDWR | O_CLOEXEC);
    if (afd < 0)
        failf("open(/dev/airlock) failed: %s", strerror(errno));
    cwasm_fd = open(cwasm_path, O_RDONLY | O_CLOEXEC);
    if (cwasm_fd < 0)
        failf("open(%s) failed: %s", cwasm_path, strerror(errno));
    devnull_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull_fd < 0)
        failf("open(/dev/null) failed: %s", strerror(errno));

    if (alloc_memfd_mmap(SHM_MAP_BYTES, &shm_fd, &shm) != 0)
        failf("alloc shm memfd failed");
    if (alloc_memfd_mmap(TEST_RAM_BYTES, &ram_fd, &ram) != 0)
        failf("alloc ram memfd failed");
    init_valid_shm(shm, 1U, TEST_RAM_BYTES);

    c2i_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    i2c_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (c2i_efd < 0 || i2c_efd < 0)
        failf("eventfd failed: %s", strerror(errno));

    memset(&base_req, 0, sizeof(base_req));
    base_req.shm_uaddr = (uint64_t)(uintptr_t)shm;
    base_req.shm_size = SHM_MAP_BYTES;
    base_req.ram_uaddr = (uint64_t)(uintptr_t)ram;
    base_req.ram_size = TEST_RAM_BYTES;
    base_req.c2i_eventfd = c2i_efd;
    base_req.i2c_eventfd = i2c_efd;
    base_req.kernel_fd = -1;
    base_req.initramfs_fd = -1;
    base_req.cwasm_fd = cwasm_fd;

    test_phase_a_cap_sys_admin(afd, &base_req);
    test_phase_b_malformed_ioctls(afd, &base_req, devnull_fd);
    test_phase_c1_lock_dos(afd, shm, &base_req);
    test_phase_c2_ring_toctou_storm(afd, shm, &base_req);
    test_phase_c3_trunc_punch_sigkill_churn(afd, cwasm_fd);
    test_phase_d_kcov_remote(afd, shm, &base_req);

    printf("AIRLOCK_HARDENING_ALL_OK\n");
    fflush(stdout);

    close(i2c_efd);
    close(c2i_efd);
    munmap(ram, TEST_RAM_BYTES);
    close(ram_fd);
    munmap(shm, SHM_MAP_BYTES);
    close(shm_fd);
    close(devnull_fd);
    close(cwasm_fd);
    close(afd);
    return 0;
}
