// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/*
 * Syzkaller pseudo-syscalls for Airlock Ring-0 Targets A, B, and C.
 * Include from syzkaller's `executor/common_linux.h` after `airlock_uapi.h`.
 */

#ifndef _AIRLOCK_COMMON_SYZKALLER_H_
#define _AIRLOCK_COMMON_SYZKALLER_H_

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "airlock_uapi.h"

#define AIRLOCK_SYZ_DEFAULT_CWASM     "/opt/airlock/vmm-core-motor.cwasm"
#define AIRLOCK_SYZ_SHM_MAP_BYTES     53248ULL
#define AIRLOCK_SYZ_MIN_RAM_BYTES     (4ULL << 20)
#define AIRLOCK_SYZ_GUEST_RAM_BYTES   (16ULL << 20)
#define AIRLOCK_SYZ_SHM_OFF_READY     0U
#define AIRLOCK_SYZ_SHM_OFF_BOOT      16U
#define AIRLOCK_SYZ_BOOT_OFF_NCPUS    0U
#define AIRLOCK_SYZ_BOOT_OFF_EXEC     4U
#define AIRLOCK_SYZ_BOOT_OFF_MEM      8U
#define AIRLOCK_SYZ_EXEC_NONE         0U
#define AIRLOCK_SYZ_EXEC_PVH          2U
#define AIRLOCK_SYZ_PVH_LOAD_GPA      0x100000U
#define AIRLOCK_SYZ_XEN_NOTE_PHYS32   18U

static inline void airlock_syz_init_shm(void *shm, uint32_t num_cpus,
                                        uint32_t exec_type, uint64_t mem_size)
{
    uint8_t *boot = (uint8_t *)shm + AIRLOCK_SYZ_SHM_OFF_BOOT;

    memset(shm, 0, AIRLOCK_SYZ_SHM_MAP_BYTES);
    memcpy(boot + AIRLOCK_SYZ_BOOT_OFF_NCPUS, &num_cpus, sizeof(num_cpus));
    memcpy(boot + AIRLOCK_SYZ_BOOT_OFF_EXEC, &exec_type, sizeof(exec_type));
    memcpy(boot + AIRLOCK_SYZ_BOOT_OFF_MEM, &mem_size, sizeof(mem_size));
    __atomic_store_n((uint32_t *)((uint8_t *)shm + AIRLOCK_SYZ_SHM_OFF_READY),
                     1U, __ATOMIC_RELEASE);
}

static long syz_airlock_open_cwasm(void)
{
    int fd = open(AIRLOCK_SYZ_DEFAULT_CWASM, O_RDONLY | O_CLOEXEC);
    return (fd < 0) ? -1L : (long)fd;
}

static long syz_airlock_setup_vm(volatile long a0, volatile long a1,
                                 volatile long a2, volatile long a3,
                                 volatile long a4, volatile long a5)
{
    void *shm_vma = (void *)(uintptr_t)a0;
    size_t shm_len = (size_t)a1;
    void *ram_vma = (void *)(uintptr_t)a2;
    size_t ram_len = (size_t)a3;
    int *c2i_out = (int *)(uintptr_t)a4;
    int *i2c_out = (int *)(uintptr_t)a5;
    int afd = -1, cwasm_fd = -1, shm_fd = -1, ram_fd = -1;
    int c2i_efd = -1, i2c_efd = -1, vm_fd = -1;
    struct airlock_create_vm req;

    if (!shm_vma || !ram_vma || ((uintptr_t)shm_vma & 4095U) || ((uintptr_t)ram_vma & 4095U))
        return -1L;
    if (shm_len < AIRLOCK_SYZ_SHM_MAP_BYTES || ram_len < AIRLOCK_SYZ_MIN_RAM_BYTES)
        return -1L;
    shm_len &= ~4095ULL;
    ram_len &= ~4095ULL;

    afd = open("/dev/airlock", O_RDWR | O_CLOEXEC);
    cwasm_fd = open(AIRLOCK_SYZ_DEFAULT_CWASM, O_RDONLY | O_CLOEXEC);
    shm_fd = memfd_create("syz-airlock-shm", MFD_CLOEXEC);
    ram_fd = memfd_create("syz-airlock-ram", MFD_CLOEXEC);
    c2i_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    i2c_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (afd < 0 || cwasm_fd < 0 || shm_fd < 0 || ram_fd < 0 || c2i_efd < 0 || i2c_efd < 0)
        goto err_out;

    if (ftruncate(shm_fd, (off_t)shm_len) != 0 || ftruncate(ram_fd, (off_t)ram_len) != 0)
        goto err_out;
    if (mmap(shm_vma, shm_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, shm_fd, 0) == MAP_FAILED)
        goto err_out;
    if (mmap(ram_vma, ram_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, ram_fd, 0) == MAP_FAILED)
        goto err_out;

    airlock_syz_init_shm(shm_vma, 1U, AIRLOCK_SYZ_EXEC_NONE, (uint64_t)ram_len);

    memset(&req, 0, sizeof(req));
    req.shm_uaddr = (uint64_t)(uintptr_t)shm_vma;
    req.shm_size = (uint64_t)shm_len;
    req.ram_uaddr = (uint64_t)(uintptr_t)ram_vma;
    req.ram_size = (uint64_t)ram_len;
    req.c2i_eventfd = c2i_efd;
    req.i2c_eventfd = i2c_efd;
    req.kernel_fd = -1;
    req.initramfs_fd = -1;
    req.cwasm_fd = cwasm_fd;

    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, &req);
    if (vm_fd < 0)
        goto err_out;

    if (c2i_out)
        *c2i_out = c2i_efd;
    else
        close(c2i_efd);
    if (i2c_out)
        *i2c_out = i2c_efd;
    else
        close(i2c_efd);

    close(ram_fd);
    close(shm_fd);
    close(cwasm_fd);
    close(afd);
    return (long)vm_fd;

err_out:
    if (i2c_efd >= 0)
        close(i2c_efd);
    if (c2i_efd >= 0)
        close(c2i_efd);
    if (ram_fd >= 0)
        close(ram_fd);
    if (shm_fd >= 0)
        close(shm_fd);
    if (cwasm_fd >= 0)
        close(cwasm_fd);
    if (afd >= 0)
        close(afd);
    return -1L;
}

/*
 * Builds an in-memory 64-bit ELF with a `PT_NOTE` (`XEN_ELFNOTE_PHYS32_ENTRY = 0x100000`)
 * and `PT_LOAD` (`p_paddr = 0x100000`) containing a flat 32-bit/64-bit trampoline + payload.
 */
static int airlock_syz_build_pvh_memfd(const uint8_t *code, size_t code_len,
                                       uint64_t mode, int *out_fd)
{
    /* Minimal 32-bit flat-to-64-bit long-mode stub ending at payload offset +0x60 when mode==2. */
    static const uint8_t lm_stub[64] = {
        /* 0x100000: load 64-bit GDT @ 0x100040, enable PAE + EFER.LME + PG, far-jmp 0x08:0x100060 */
        0x0f, 0x01, 0x15, 0x58, 0x00, 0x10, 0x00, /* lgdt [0x100058] */
        0x0f, 0x20, 0xe0,                         /* mov eax, cr4 */
        0x83, 0xc8, 0x20,                         /* or eax, 0x20 (PAE) */
        0x0f, 0x22, 0xe0,                         /* mov cr4, eax */
        0xb8, 0x00, 0x20, 0x10, 0x00,             /* mov eax, 0x102000 (PML4) */
        0x0f, 0x22, 0xd8,                         /* mov cr3, eax */
        0xb9, 0x80, 0x00, 0x00, 0xc0,             /* mov ecx, 0xc0000080 */
        0x0f, 0x32,                               /* rdmsr */
        0x0d, 0x00, 0x01, 0x00, 0x00,             /* or eax, 0x100 (LME) */
        0x0f, 0x30,                               /* wrmsr */
        0x0f, 0x20, 0xc0,                         /* mov eax, cr0 */
        0x0d, 0x00, 0x00, 0x00, 0x80,             /* or eax, 0x80000000 (PG) */
        0x0f, 0x22, 0xc0,                         /* mov cr0, eax */
        0xea, 0x60, 0x00, 0x10, 0x00, 0x08, 0x00  /* ljmp 0x08:0x100060 */
    };
    struct pvh_xen_note {
        Elf64_Nhdr hdr;
        char name[4];
        uint32_t entry;
    } __attribute__((packed)) note;
    const size_t stub_sz = (mode == 2ULL) ? 0x3000ULL : 0ULL;
    const size_t max_code = 4096U;
    size_t copy_len = code_len > max_code ? max_code : code_len;
    const size_t ehdr_sz = sizeof(Elf64_Ehdr);
    const size_t phdr_sz = 2U * sizeof(Elf64_Phdr);
    const size_t note_off = ehdr_sz + phdr_sz;
    const size_t img_off = 4096U;
    const size_t total_sz = img_off + stub_sz + max_code;
    uint8_t *buf;
    Elf64_Ehdr ehdr;
    Elf64_Phdr phdrs[2];
    int fd;

    fd = memfd_create("syz-airlock-pvh", MFD_CLOEXEC);
    if (fd < 0)
        return -1;
    if (ftruncate(fd, (off_t)total_sz) != 0) {
        close(fd);
        return -1;
    }
    buf = (uint8_t *)mmap(NULL, total_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) {
        close(fd);
        return -1;
    }
    memset(buf, 0, total_sz);

    memset(&ehdr, 0, sizeof(ehdr));
    memcpy(ehdr.e_ident, ELFMAG, SELFMAG);
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
    ehdr.e_ident[EI_VERSION] = EV_CURRENT;
    ehdr.e_type = ET_EXEC;
    ehdr.e_machine = EM_X86_64;
    ehdr.e_version = EV_CURRENT;
    ehdr.e_entry = AIRLOCK_SYZ_PVH_LOAD_GPA;
    ehdr.e_phoff = ehdr_sz;
    ehdr.e_ehsize = sizeof(Elf64_Ehdr);
    ehdr.e_phentsize = sizeof(Elf64_Phdr);
    ehdr.e_phnum = 2;
    memcpy(buf, &ehdr, sizeof(ehdr));

    memset(&note, 0, sizeof(note));
    note.hdr.n_namesz = 4;
    note.hdr.n_descsz = 4;
    note.hdr.n_type = AIRLOCK_SYZ_XEN_NOTE_PHYS32;
    memcpy(note.name, "Xen", 4);
    note.entry = AIRLOCK_SYZ_PVH_LOAD_GPA;
    memcpy(buf + note_off, &note, sizeof(note));

    memset(phdrs, 0, sizeof(phdrs));
    phdrs[0].p_type = PT_NOTE;
    phdrs[0].p_flags = PF_R;
    phdrs[0].p_offset = note_off;
    phdrs[0].p_filesz = sizeof(note);
    phdrs[0].p_memsz = sizeof(note);
    phdrs[0].p_align = 4;

    phdrs[1].p_type = PT_LOAD;
    phdrs[1].p_flags = PF_R | PF_W | PF_X;
    phdrs[1].p_offset = img_off;
    phdrs[1].p_vaddr = AIRLOCK_SYZ_PVH_LOAD_GPA;
    phdrs[1].p_paddr = AIRLOCK_SYZ_PVH_LOAD_GPA;
    phdrs[1].p_filesz = stub_sz + max_code;
    phdrs[1].p_memsz = stub_sz + max_code;
    phdrs[1].p_align = 4096;
    memcpy(buf + ehdr_sz, phdrs, sizeof(phdrs));

    if (mode == 2ULL) {
        static const uint64_t gdt_entries[2] = { 0ULL, 0x00af9a000000ffffULL };
        uint8_t *img = buf + img_off;
        uint64_t pml4e = 0x103003ULL;
        uint64_t pdpte = 0x104003ULL;
        uint64_t pde = 0x000083ULL;
        uint16_t gdtr_lim = (uint16_t)(sizeof(gdt_entries) - 1);
        uint32_t gdtr_base = AIRLOCK_SYZ_PVH_LOAD_GPA + 0x40U;

        memcpy(img, lm_stub, sizeof(lm_stub));
        memcpy(img + 0x40U, gdt_entries, sizeof(gdt_entries));
        memcpy(img + 0x58U, &gdtr_lim, sizeof(gdtr_lim));
        memcpy(img + 0x5aU, &gdtr_base, sizeof(gdtr_base));
        /* Simple 2 MiB identity page table at 0x102000 (PML4) / 0x103000 (PDPT) / 0x104000 (PD) */
        memset(img + 0x60U, 0xf4, 4); /* hlt fallback before user code */
        memcpy(img + 0x2000U, &pml4e, sizeof(pml4e));
        memcpy(img + 0x3000U, &pdpte, sizeof(pdpte));
        memcpy(img + 0x4000U, &pde, sizeof(pde));
        if (code && copy_len > 0)
            memcpy(img + 0x60U, code, copy_len);
        /* Ensure fuzzed stream always terminates in `hlt` if control flows off the end. */
        img[0x60U + copy_len] = 0xf4;
    } else {
        uint8_t *img = buf + img_off;
        memset(img, 0xf4, max_code);
        if (code && copy_len > 0)
            memcpy(img, code, copy_len);
    }

    munmap(buf, total_sz);
    *out_fd = fd;
    return 0;
}

static long syz_airlock_run_guest(volatile long a0, volatile long a1,
                                  volatile long a2, volatile long a3,
                                  volatile long a4)
{
    const uint8_t *code = (const uint8_t *)(uintptr_t)a0;
    size_t code_len = (size_t)a1;
    uint64_t mode = (uint64_t)a2;
    uint64_t ncpu = (uint64_t)a3;
    uint64_t flags = (uint64_t)a4;
    int afd = -1, cwasm_fd = -1, shm_fd = -1, ram_fd = -1, kernel_fd = -1;
    int c2i_efd = -1, i2c_efd = -1, vm_fd = -1;
    void *shm = MAP_FAILED, *ram = MAP_FAILED;
    struct airlock_create_vm req;
    struct timespec run_ts = { .tv_sec = 0, .tv_nsec = 25000000L }; /* 25ms */

    (void)flags;
    if (ncpu < 1 || ncpu > 4)
        ncpu = 1;

    if (airlock_syz_build_pvh_memfd(code, code_len, mode, &kernel_fd) != 0)
        return -1L;

    afd = open("/dev/airlock", O_RDWR | O_CLOEXEC);
    cwasm_fd = open(AIRLOCK_SYZ_DEFAULT_CWASM, O_RDONLY | O_CLOEXEC);
    shm_fd = memfd_create("syz-run-shm", MFD_CLOEXEC);
    ram_fd = memfd_create("syz-run-ram", MFD_CLOEXEC);
    c2i_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    i2c_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (afd < 0 || cwasm_fd < 0 || shm_fd < 0 || ram_fd < 0 || c2i_efd < 0 || i2c_efd < 0)
        goto out;

    if (ftruncate(shm_fd, AIRLOCK_SYZ_SHM_MAP_BYTES) != 0 ||
        ftruncate(ram_fd, AIRLOCK_SYZ_GUEST_RAM_BYTES) != 0)
        goto out;

    shm = mmap(NULL, AIRLOCK_SYZ_SHM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    ram = mmap(NULL, AIRLOCK_SYZ_GUEST_RAM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, ram_fd, 0);
    if (shm == MAP_FAILED || ram == MAP_FAILED)
        goto out;

    airlock_syz_init_shm(shm, (uint32_t)ncpu, AIRLOCK_SYZ_EXEC_PVH,
                         AIRLOCK_SYZ_GUEST_RAM_BYTES);

    memset(&req, 0, sizeof(req));
    req.shm_uaddr = (uint64_t)(uintptr_t)shm;
    req.shm_size = AIRLOCK_SYZ_SHM_MAP_BYTES;
    req.ram_uaddr = (uint64_t)(uintptr_t)ram;
    req.ram_size = AIRLOCK_SYZ_GUEST_RAM_BYTES;
    req.c2i_eventfd = c2i_efd;
    req.i2c_eventfd = i2c_efd;
    req.kernel_fd = kernel_fd;
    req.initramfs_fd = -1;
    req.cwasm_fd = cwasm_fd;

    vm_fd = ioctl(afd, AIRLOCK_IOC_CREATE_VM, &req);
    if (vm_fd >= 0) {
        nanosleep(&run_ts, NULL);
        close(vm_fd);
    }

out:
    if (ram != MAP_FAILED)
        munmap(ram, AIRLOCK_SYZ_GUEST_RAM_BYTES);
    if (shm != MAP_FAILED)
        munmap(shm, AIRLOCK_SYZ_SHM_MAP_BYTES);
    if (i2c_efd >= 0)
        close(i2c_efd);
    if (c2i_efd >= 0)
        close(c2i_efd);
    if (ram_fd >= 0)
        close(ram_fd);
    if (shm_fd >= 0)
        close(shm_fd);
    if (kernel_fd >= 0)
        close(kernel_fd);
    if (cwasm_fd >= 0)
        close(cwasm_fd);
    if (afd >= 0)
        close(afd);
    return (vm_fd >= 0) ? 0L : -1L;
}

#endif /* _AIRLOCK_COMMON_SYZKALLER_H_ */
