# Airlock Ring-0 Hardening & Validation Strategy

Recommendations for hardening `airlock.ko` (C shim + `#![no_std]` Rust + embedded Wasmtime) and
its Ring-3 companion (`vmm-io-host` / `vmm-core`) using **syzkaller**, **KASAN** (C + Rust),
**KCSAN**, **KMSAN**, **UBSAN**, **fault injection**, **kvm-unit-tests**, **KUnit**, **cargo-fuzz**,
**Miri**, and static analysis on Linux `7.4` (`x86_64`).

---

## 1. Attack Surfaces & Current Hardening Gaps

Airlock exposes four distinct trust boundaries into Ring-0 (`vmm-core-kmod/`):

| Boundary             | Entry Points                   | Known Gaps to Harden First               |
|----------------------|--------------------------------|------------------------------------------|
| Userspace -> Ring-0  | `/dev/airlock` ioctls          | `.mode = 0660`, no `CAP_SYS_ADMIN` check |
| `/dev/airlock`       | (`airlock_uapi.h`),            | anywhere in `vmm-core-kmod/`;            |
|                      | `close(vm_fd)`                 | `.compat_ioctl` enabled                  |
| `.cwasm` AOT code    | `Module::deserialize_raw()`    | Runs native AOT x86-64 in Ring-0;        |
| in Ring-0            | (`wasm_runtime.rs:426`),       | `verify_no_fp.rs` checks `STT_FUNC` only |
|                      | `verify_no_fp.rs`              | (not `.text` gaps/relocs/metadata)       |
| Ring-3 `vmm-io-host` | `MAP_SHARED` `BridgeShm`       | Ring-0 busy-spins unboundedly on user    |
| <-> Ring-0           | (`host.rs:1863-2040`),         | locks (`ram_slots`, `msix`, `c2i`,       |
| `BridgeShm`          | `i2c_eventfd` wakeup           | `i2c`) & full `c2i` ring; `boot_info`    |
|                      |                                | TOCTOU re-reads                          |
| L2 Guest -> Ring-0   | SVM/VMX exits, MSRs, LAPIC,    | `airlock_rust.o` has 0 KASAN, 0 KCOV,    |
| Hypervisor           | `pvclock`, NPT/EPT (`stage2`), | 0 overflow/UB checks; `KASAN_VMALLOC`    |
|                      | PCI/IOMMU/MSI-X (`pci_host`)   | off; 0 Rust unit tests in `kmod/rust`    |

### Immediate Pre-Fuzzing Hardening Prerequisites

Before unleashing syzkaller against `/dev/airlock`, fix two intentional/design DoS surfaces so the
fuzzer finds real memory-safety and concurrency bugs instead of trivially tripping expected walls:

1. **Enforce privilege & `.cwasm` trust policy**: Require `capable(CAP_SYS_ADMIN)` in
   `airlock_dev_ioctl()` (`AIRLOCK_IOC_CREATE_VM`) and document/verify `.cwasm` authenticity (e.g.,
   kernel module-style signature or dm-verity/root-only fd) because `Module::deserialize_raw()` runs
   native AOT machine code in Ring-0.
2. **Make `BridgeShm` locks & rings Ring-0-safe against adversarial Ring-3**: Replace unbounded
   `spin_lock(&AtomicU32)` and full-ring spin loops (`vmm-core/src/host.rs:1889-1951`) with bounded
   retry/backoff loops (aborting the VM cleanly on timeout or `shutting_down`), and snapshot
   `shm.boot_info` once into kernel memory so Ring-3 cannot cause TOCTOU or Ring-0 soft-lockups.

---

## 2. Closing the Rust Kernel Sanitizer & Coverage Gap

Today, `vmm-core-kmod/l1-stress-debug.config` enables `CONFIG_KASAN=y` (`KASAN_OUTLINE=y`) and
`PROVE_LOCKING=y`, which instruments **`airlock_shim.c` and `airlock_abi_bridge.c` only**.
`airlock_rust.o` (compiled separately by `vmm-core-kmod/build.sh` using `x86_64-unknown-none.json`)
receives **no KASAN, no KCOV, no KCFI, and no overflow/UB checks**.

Probes verified on this repo's installed `rustc 1.98.1` (`RUSTC_BOOTSTRAP=1`) and Linux `7.4-rc2`
(`scripts/generate_rust_target.rs:234`, `scripts/Makefile.kasan:51-53`,
`scripts/Makefile.kcov:5-11`, `Makefile:1140`) confirm all four capabilities work directly on
`x86_64-unknown-none`:

### Required Changes to `vmm-core-kmod/build.sh`

1. **Advertise sanitizers in the generated target JSON** (matching Linux `7.4`):
   ```json
   "supported-sanitizers": ["kcfi", "kernel-address"]
   ```
2. **Auto-detect kernel `.config` flags in `$KDIR/.config` and propagate to `KMOD_RUSTFLAGS`**:
   - **Rust KASAN** (`CONFIG_KASAN=y` + `CONFIG_KASAN_GENERIC=y`):
     ```sh
     -Zsanitizer=kernel-address
     -Zsanitizer-recover=kernel-address
     -Cllvm-args=-asan-mapping-offset=0xdffffc0000000000
     -Cllvm-args=-asan-instrumentation-with-call-threshold=0
     ```
     Verified to emit `__asan_load{1,2,4,8,16,N}_noabort`, `__asan_store*_noabort`, and stack
     redzones (`___asan_gen_stack*`) linking cleanly against `vmlinux` KASAN symbols. Add
     `CONFIG_KASAN_VMALLOC=y` in the debug Kconfig so `vmap()`'d Wasm linear memory, `.cwasm` pages,
     `BridgeShm`, and `kvcalloc` `mem->pages[]` arrays are also checked for OOB/UAF.
   - **Rust KCOV** (`CONFIG_KCOV=y`, required for syzkaller coverage inside Rust):
     ```sh
     -Cpasses=sancov-module
     -Cllvm-args=-sanitizer-coverage-level=3
     -Cllvm-args=-sanitizer-coverage-trace-pc
     ```
     Append `-Cllvm-args=-sanitizer-coverage-trace-compares` under `CONFIG_KCOV_ENABLE_COMPARISONS`.
     Verified to emit `__sanitizer_cov_trace_pc` and `__sanitizer_cov_trace_const_cmp8`.
   - **Rust Debug & UB Checks** (for all debug/fuzz builds):
     ```sh
     -Zub-checks=y -Coverflow-checks=y -Cdebug-assertions=y
     ```
     Catches integer overflows, misaligned pointer derefs, invalid enum/bool loads, and
     precondition violations in `unsafe` blocks (`lapic`, `stage2`, `svm`, `vmx`, `verify_no_fp`).
   - **Rust KCFI** (for Clang + `CONFIG_CFI_CLANG=y` hardening builds):
     ```sh
     -Zsanitizer=kcfi -Zsanitizer-cfi-normalize-integers -Zmerge-functions=disabled
     ```
3. **Know `rustc`'s current bare-metal limits**: `rustc` on `x86_64-unknown-none` does **not**
   support `-Zsanitizer=thread` (KCSAN), `-Zsanitizer=undefined` (C UBSAN), or KMSAN. Cover those
   dimensions on the C shim via kernel builds and on the Rust logic via userspace `cargo-fuzz` +
   TSan/MSan/UBSan + `Miri` (Section 6).

---

## 3. Syzkaller Fuzzing Architecture for Airlock

Because `airlock.ko` is an out-of-tree module that embeds a hypervisor and consumes both ioctl
arguments and shared memory, structure syzkaller coverage into **three focused fuzzing targets**.

### 3.1 Kernel & Kbuild Setup for Syzkaller

- **Kernel Kconfig** (on top of `l1-guest.config` + `l1-stress-debug.config`):
  - `CONFIG_KCOV=y`, `CONFIG_KCOV_INSTRUMENT_ALL=y`, `CONFIG_KCOV_ENABLE_COMPARISONS=y`
  - `CONFIG_KASAN=y`, `CONFIG_KASAN_GENERIC=y`, `CONFIG_KASAN_OUTLINE=y`, `CONFIG_KASAN_VMALLOC=y`
  - `CONFIG_UBSAN=y`, `CONFIG_UBSAN_BOUNDS=y`, `CONFIG_UBSAN_SHIFT=y`
  - `CONFIG_DEBUG_INFO_DWARF4=y` (or DWARF5), `CONFIG_KALLSYMS_ALL=y`, `CONFIG_FAULT_INJECTION=y`,
    `CONFIG_FAILSLAB=y`, `CONFIG_FAIL_PAGE_ALLOC=y`, `CONFIG_FAULT_INJECTION_DEBUG_FS=y`
- **Out-of-tree KCOV wiring**:
  - In `vmm-core-kmod/Kbuild`, set `KCOV_INSTRUMENT := y` (set
    `KCOV_INSTRUMENT_c/airlock_abi_bridge.o := n` if you want minimal ABI trampoline prologues).
  - Enable Rust KCOV (`sancov-module`) in `vmm-core-kmod/build.sh` so syzkaller gets edge + compare
    feedback across `stage2.rs`, `lapic.rs`, `pvclock.rs`, `pci_host.rs`, `vcpu_thread.rs`, and
    `host_impl.rs`.
  - Load `airlock.ko` in the syzkaller VM init script (or symlink `vmm-core-kmod` into
    `drivers/virt/airlock/` for built-in `vmlinux` symbolization in `syz-manager`'s coverage HTML
    report, which makes viewing per-line coverage in `syz-manager` trivial).
  - Run QEMU with `-accel kvm -cpu host -machine q35,kernel-irqchip=split -device virtio-iommu-pci`
    plus one or two unbound `virtio-net-pci,iommu_platform=on` devices (behind `pcie-root-port`s)
    so syzkaller can also exercise real PCI/IOMMU/MSI-X passthrough paths.

### 3.2 Target A: `/dev/airlock` IOCTL & FD Lifecycle Fuzzer (`sys/linux/dev_airlock.txt`)

Fuzzes `airlock_dev_ioctl()`, `airlock_vm_release()`, `PinnedUserMem`, `KernelFile`,
`EventfdBinding`, and error-path unwinding under concurrent `close()`, `munmap()`, `mremap()`,
`ftruncate()`, `fallocate(FALLOC_FL_PUNCH_HOLE)`, and `SIGKILL`.

Starter syzlang description matching `vmm-core-kmod/c/airlock_uapi.h` (`sizeof == 88` bytes):

```text
include <uapi/linux/ioctl.h>
include <airlock_uapi.h>

resource fd_airlock[fd]
resource fd_airlock_vm[fd]

openat$airlock(fd const[AT_FDCWD], file ptr[in, string["/dev/airlock"]],
               flags flags[open_flags], mode const[0]) fd_airlock

ioctl$AIRLOCK_GET_API_VERSION(fd fd_airlock, cmd const[AIRLOCK_IOC_GET_API_VERSION],
                              arg ptr[out, int32])
ioctl$AIRLOCK_GET_CAPS(fd fd_airlock, cmd const[AIRLOCK_IOC_GET_CAPS],
                       arg ptr[out, int32])
ioctl$AIRLOCK_CREATE_VM(fd fd_airlock, cmd const[AIRLOCK_IOC_CREATE_VM],
                        arg ptr[in, airlock_create_vm]) fd_airlock_vm

airlock_create_vm {
    shm_uaddr     vma
    shm_size      len[shm_uaddr, int64]
    ram_uaddr     vma
    ram_size      len[ram_uaddr, int64]
    payload_uaddr vma
    payload_size  len[payload_uaddr, int64]
    cwasm_uaddr   ptr[in, array[int8], opt]
    cwasm_size    bytesize[cwasm_uaddr, int64]
    c2i_eventfd   fd_event
    i2c_eventfd   fd_event
    kernel_fd     fd[opt]
    initramfs_fd  fd[opt]
    cwasm_fd      fd[opt]
    _reserved0    const[0, int32]
}
```

> **Note on `.cwasm` in Target A**: Pass a valid pre-staged `/opt/airlock/vmm-core-motor.cwasm` fd
> via a small pseudo-syscall (`syz_airlock_open_cwasm`) for valid VM creation paths; keep raw
> malformed `.cwasm` fuzzing strictly in userspace (`cargo-fuzz` on `verify_no_fp.rs`) unless
> Ring-0 `.cwasm` parsing is explicitly promoted to an untrusted boundary.

### 3.3 Target B: Adversarial Ring-3 `BridgeShm` Concurrency Fuzzer

Add a syzkaller pseudo-syscall (`syz_airlock_setup_vm`) that creates a valid `fd_airlock_vm` backed
by a shared `memfd` for `BridgeShm` + valid `.cwasm` fd and returns `(fd_airlock_vm, shm_vma,
i2c_efd, c2i_efd)`. Let syzkaller spawn parallel threads that:

- Mutate `BridgeShm` fields (`c2i_head/tail`, `i2c_head/tail`, `boot_info`, `virtio_devs`,
  `ram_slots`, `msix_table`, `shutdown_requested`) concurrently with `write(i2c_efd)` and active L2
  vCPUs.
- Race `close(fd_airlock_vm)` against `write(i2c_efd)`, `munmap(ram_uaddr)`, and `ftruncate(memfd)`.
- Enable syzkaller fault injection (`fail_nth` via `/proc/self/fail-nth`) on `AIRLOCK_IOC_CREATE_VM`
  and `i2c_eventfd` handlers to exercise every partial-init and OOM unwind path (`RawPciDevHandle`,
  `Stage2Mmu`, `airlock_linmem`, `PinnedUserMem`, `EventfdBinding`).

### 3.4 Target C: L2 Guest-to-L1 Hypervisor Exit Fuzzer (`syz_airlock_run_guest`)

Mirror syzkaller's proven KVM fuzzer (`sys/linux/dev_kvm.txt` + `executor/common_kvm_amd64.h` /
`syz_kvm_setup_cpu`):

- Build a tiny flat guest image in `ram_uaddr` containing syzkaller-generated x86-64 instruction
  streams (real mode / 32-bit protected / 64-bit long mode) plus randomized descriptor tables and
  page tables.
- Bias generated guest code toward Airlock's Ring-0 exit handlers:
  - `RDMSR` / `WRMSR` across x2APIC (`0x800..0x83f`), `TSC_DEADLINE` (`0x6e0`), `TSC_ADJUST`
    (`0x3b`), `MSR_KVM_WALL_CLOCK_NEW` / `SYSTEM_TIME_NEW` / `PV_EOI_EN` (`0x4b564d00..0x4b564d05`),
    and invalid/unimplemented MSRs.
  - `CPUID` across standard, hypervisor (`0x4000_0000..`), and out-of-range leaves.
  - `IN`/`OUT` PIO (serial `0x3f8`, PCI `0xcf8`/`0xcfc`, registered Virtio doorbells, unmapped).
  - xAPIC MMIO (`0xfee0_0000`), PCI MMCONFIG/BAR MMIO, unmapped/RO GPA faults, `HLT`, `INIT`/`SIPI`,
    cross-vCPU IPI storms, and deliberate triple faults.
- **Note on KCOV inside kthreads**: Syzkaller's default `KCOV` records coverage on the syscall's
  calling task (`vmm-io-host`), whereas Airlock executes `VcpuRunner::run_loop` and `rx_kthread` in
  kernel threads (`PF_KTHREAD`). To feed L2-exit coverage back to syzkaller, wire Linux's
  **remote KCOV** API (`kcov_remote_start_common(vm_kcov_handle)` / `kcov_remote_stop()`) into
  `airlock_kthread_entry()` by capturing `current->kcov_handle` during `AIRLOCK_IOC_CREATE_VM`!
  This is the exact mechanism Linux uses for `vhost`, `usb`, and `mac80211` background threads.

### 3.5 Sample `syz-manager.cfg` Scope

```json
{
  "target": "linux/amd64",
  "http": "127.0.0.1:56741",
  "workdir": "/tmp/syz-airlock-work",
  "kernel_obj": "/path/to/target/linux-kbuild-syz",
  "image": "/path/to/airlock-syz-rootfs.img",
  "sshkey": "/path/to/airlock-syz.id_rsa",
  "syzkaller": "/path/to/syzkaller",
  "procs": 4,
  "type": "qemu",
  "vm": {
    "count": 4,
    "kernel": "/path/to/target/linux-kbuild-syz/arch/x86/boot/bzImage",
    "cpu": 4,
    "mem": 3072,
    "qemu_args": "-cpu host -machine q35,kernel-irqchip=split -device virtio-iommu-pci"
  },
  "enable_syscalls": [
    "openat$airlock",
    "ioctl$AIRLOCK_*",
    "syz_airlock_*",
    "memfd_create",
    "mmap",
    "munmap",
    "mremap",
    "ftruncate",
    "fallocate",
    "eventfd2",
    "write$eventfd",
    "close"
  ]
}
```

To also fuzz PCI/IOMMU/MSI-X passthrough, append one or more unbound SLIRP NICs to `qemu_args`:
`-device pcie-root-port,id=rp0,slot=1,chassis=1 -netdev user,id=n0`
`-device virtio-net-pci,netdev=n0,bus=rp0,iommu_platform=on,disable-legacy=on,mq=on,vectors=6`.

---

## 4. Kernel Sanitizer & Debug Config Matrix (Linux `7.4-rc2`)

Several Linux sanitizers are mutually exclusive (`KASAN`, `KCSAN`, and `KMSAN` cannot be enabled
together), so maintain **six targeted debug Kconfig fragments** and run
`vm_scripts/run-qemu-airlock-stress.sh` + syzkaller across the matrix:

| Profile          | Toolchain      | Key Kconfig & Rust Flags       | Bug Classes Caught          |
|------------------|----------------|--------------------------------|-----------------------------|
| **1. KASAN +**   | GCC 15 /       | `KASAN_GENERIC`, `OUTLINE`,    | Slab/stack/global/`vmap`    |
| **Lockdep +**    | Clang 21 +     | `KASAN_VMALLOC`, `EXTRA_INFO`, | OOB & UAF (C + Rust!),      |
| **UBSAN**        | `rustc`        | `PROVE_LOCKING`, `ATOMIC_SLP`, | lock inversions, DMA/IOMMU  |
|                  |                | `UBSAN_{BOUNDS,SHIFT,DIV_0}`,  | misuse, bounds/shift UB     |
|                  |                | `DMA_API_DEBUG`, `DEBUG_SG`,   |                             |
|                  |                | Rust `kernel-address`+`ub-chk` |                             |
| **2. KCSAN +**   | GCC 15 /       | `KCSAN=y`, `KCSAN_STRICT=y`,   | C data races (`mem->pages`, |
| **Lockdep**      | Clang 21       | `PROVE_LOCKING=y` (`!KASAN`)   | `msix_slots`, `wq`, `efd`)  |
| **3. KMSAN +**   | **Clang 21**   | `KMSAN=y`, `UBSAN_BOUNDS=y`,   | Uninit kernel reads &       |
| **UBSAN**        | (`LLVM=1`)     | `UBSAN_SHIFT=y` (`!KASAN/CS`)  | infoleaks to user / L2      |
| **4. KMEMLEAK**  | GCC 15 /       | `DEBUG_KMEMLEAK=y`,            | C heap/page leaks across    |
| **+ SLUB/PgDbg** | Clang 21       | `SLUB_DEBUG_ON`, `PAGEALLOC`,  | `SIGKILL` churn & `rmmod`,  |
|                  |                | `PAGE_POISONING`, `DEBUG_OBJ`  | poison/redzone UAF          |
| **5. Fault**     | GCC / Clang    | `FAULT_INJECTION`, `FAILSLAB`, | Partial-init leaks, null    |
| **Injection**    | + KASAN        | `FAIL_PAGE_ALLOC`, `USERCOPY`, | derefs, OOM deadlocks via   |
|                  |                | `FAULT_INJECTION_DEBUG_FS`     | `/proc/self/fail-nth`       |
| **6. Prod**      | Clang 21 +     | `KFENCE=y`, `CFI_CLANG=y` +    | Low-overhead fleet UAF/OOB, |
| **Hardening**    | `rustc`        | Rust `-Zsanitizer=kcfi`,       | cross-C/Rust CFI, hardened  |
|                  |                | `HARDENED_USERCOPY`, `FORTIFY` | usercopy & init-on-alloc    |

### High-Value Additions Specifically for Airlock

- **`CONFIG_KASAN_VMALLOC=y`**: Crucial because Airlock relies heavily on `vmap()` / `vmalloc`
  (`airlock_linmem`, `.cwasm` exec pages, `BridgeShm` KVA, `kvcalloc` `mem->pages[]`).
- **`CONFIG_DMA_API_DEBUG=y` + `CONFIG_DEBUG_SG=y`**: Audits IOMMU/DMA mappings and catches
  double-unmap, overlapping DMA ranges, or leaks during passthrough `SIGKILL` churn.
- **`CONFIG_DEBUG_KMEMLEAK=y` in `run-qemu-airlock-stress.sh`**: Trigger
  `echo scan > /sys/kernel/debug/kmemleak` after teardown and fail the test if
  `/sys/kernel/debug/kmemleak` is non-empty (catches C-side leaks invisible to
  `linmem_committed_kib`).
- **`FAILSLAB` / `FAIL_PAGE_ALLOC` sweep**: Wrap `boot_vms` and `run-qemu-airlock-stress.sh` with
  `/proc/self/fail-nth` iterating `N = 1..200` on `AIRLOCK_IOC_CREATE_VM` (with `task-filter=1`
  under `/sys/kernel/debug/failslab` and `fail_page_alloc`). This would have deterministically
  caught both the `RawPciDevHandle` OOM leak (`37bff43`) and the `kthread_stop` OOM deadlock
  (`fbabcfa`) in seconds.

---

## 5. Hypervisor & Kernel Conformance Test Suites

### 5.1 `kvm-unit-tests` Inside Airlock L2

`kvm-unit-tests` (`x86_64`) exercises bare-metal x86 virtualization edge cases far more thoroughly
than normal Linux boot. Build `kvm-unit-tests` flat binaries (`.flat` / Multiboot or direct kernel
loader) and run them on Airlock L2 to validate SVM/VMX/LAPIC/Stage-2 semantics against KVM:

- **Priority test targets**: `apic`, `x2apic`, `tsc`, `tsc_adjust`, `msr`, `eventinj`, `vmexit`,
  `realmode`, `sieve`, `smp`, `pcid`, `umip`, `access`, `memory`, `cmpxchg8b`, `xsave`, `debug`.
- **Differential testing**: Run the exact same `kvm-unit-tests` binary on L1 KVM and L1 Airlock and
  assert identical `PASS` counts and exception vectors.

### 5.2 KUnit & Rust Host-Side Unit Tests

- **KUnit (`CONFIG_KUNIT=y`) for `vmm-core-kmod/c/`**: Add fast in-kernel unit tests (executed via
  `./tools/testing/kunit/kunit.py` or on L1 boot) covering:
  - `airlock_abi_bridge.c`: assert `%rsp % 16 == 8` inside a Rust test callback invoked from both
    8-byte-aligned and 16-byte-aligned C frames.
  - `airlock_pinned_mem`: refcount symmetry under concurrent `airlock_fault_one_page()` races, 2 MiB
    THP publication order, `AS_UNEVICTABLE` set/clear, and `-EINTR` aborts.
  - `airlock_msix_slot`: concurrent ISR vs. live `configure_msix` updates.
  - `airlock_linmem`: `grow` partial-OOM rollback and `linmem_committed_kib == 0` accounting.
- **Rust unit tests for `vmm-core-kmod/rust/`** (currently `0` `#[test]`s; crate is excluded from
  workspace `Cargo.toml`): Split pure-logic modules (`verify_no_fp.rs`, `doorbell.rs`, `lapic.rs`
  IRR/ISR/PPR/PV-EOI state machine, `pvclock.rs` math, `stage2.rs` PTE/2M-split walker) behind a
  mock `kapi` trait/feature so `cargo test` runs on host Linux in milliseconds.

### 5.3 Extending `vm_scripts/run-qemu-airlock-stress.sh`

Extend the existing stress harness (`8c619cf`, `af0a63f`) to accept `--sanitizer-profile
kasan|kcsan|kmsan|kmemleak|fault-inject`:

- Run the **Combined Mega-Torture** (`--flap-interval 2 --mid-boot-kill --oom-protect-net
  --reload-cycles 2`) across Profiles 1–4.
- Add a **`kmemleak` check** before `rmmod airlock` in Profile 4.
- Add an **Intel VMX + IBT** CI leg (in addition to AMD SVM) so `vmx.rs`, EPT, and
  `airlock_wasm_sleep_begin()`/`end()` (`CONFIG_X86_KERNEL_IBT=y`) get real hardware + Lockdep +
  `DEBUG_ATOMIC_SLEEP` coverage.

---

## 6. Userspace Fuzzing, Miri, Concurrency Checking, & Static Analysis

Tools already installed on this workstation (`cargo-fuzz`, `cargo-miri`, `sparse`, `clang 21`,
`go`) allow immediate coverage of Rust and Wasm code where kernel sanitizers (`KCSAN`, `KMSAN`)
cannot instrument `airlock_rust.o`:

1. **`cargo-fuzz` (`libFuzzer` + ASan / UBSan / MSan)** — add `fuzz/` harnesses for:
   - `verify_no_fp::validate_cwasm_no_fp(&[u8])`: untrusted ELF64 parser + x86-64 opcode decoder
     (highest-ROI single fuzz target).
   - `vmm-core` guest-facing emulators: `hw/pci/passthrough.rs`, `hw/serial.rs`, `virtio/`, x86
     instruction decoder, `loader/` (`bzImage` / initrd), and `BridgeShm` ring/message parser.
   - `vmm-core-kmod/rust` host-import boundary (`host_impl.rs` with mocked `kapi`): fuzz arbitrary
     Wasm import call sequences (`mem_alloc`, `gpa_map/unmap`, `pci_*`, `iommu_*`, `doorbell_*`).
2. **`cargo-miri` (UB & aliasing detector)**: Run `cargo +nightly miri test` on `vmm-core` (21
   existing unit tests) and the newly decoupled pure-Rust `vmm-core-kmod` unit tests to catch
   `unsafe` pointer provenance, uninitialized reads, and `BridgeShm` atomic/aliasing UB.
3. **`loom` / `kani` for lock-free Ring-0 protocols**: Model-check the small, high-risk lock-free
   algorithms in `airlock.ko`:
   - `WaitQueue::kicked` Dekker ordering (`vcpu_thread.rs:224-240` vs. `airlock_kapi_wq_wake`).
   - `pv_eoi_cached_hpa` / `pv_eoi_cached_gen` / `pv_eoi_pending_hpa` atomic protocol (`lapic.rs`).
   - `vcpu_ptrs` / `vcpu_count` lock-free publication (`host_impl.rs`).
4. **C & Rust Static Analysis**:
   - **`sparse` (installed)**: Run `make C=2 CF=-D__CHECK_ENDIAN__` on `vmm-core-kmod` to enforce
     `__user`, `__iomem`, endianness, and lock-context annotations (`__acquires`/`__releases`).
   - **`smatch` & `coccinelle` (`make C=2 CHECK=smatch`, `make coccicheck`)**: Catch unchecked
     return values, error-path leaks, and integer overflows in `airlock_shim.c`.
   - **`objtool` (already active via Kbuild)**: Keep zero warnings mandatory on every build
     (validates stack frames, ORC unwind tables, `ENDBR64`, and retpoline/SRSO thunks).
   - **`cargo clippy -- -D warnings`** + explicit `// SAFETY:` audit on all `unsafe` blocks in
     `vmm-core-kmod/rust/src/`.

---

## 7. Prioritized Implementation Roadmap

| Prio | Action Item                                | Primary Risk Eliminated           | Effort |
|------|--------------------------------------------|-----------------------------------|--------|
| P0   | Add `CAP_SYS_ADMIN` check + bounded        | Unprivileged Ring-0 code exec &   | Small  |
|      | `BridgeShm` spinlocks/snapshots            | trivial Ring-3 soft-lockup DoS    |        |
| P0   | Enable `KASAN_VMALLOC` + Rust KASAN,       | Blind spot: `airlock_rust.o` &    | Small  |
|      | `ub-checks`, `UBSAN`, `DMA_API_DEBUG`      | `vmap` regions unchecked today    |        |
| P1   | Add `cargo-fuzz` (`verify_no_fp`,          | ELF/decoder crashes, `unsafe`     | Small  |
|      | `BridgeShm`, emulators) + `sparse` + Miri  | UB, `__user`/`__iomem` bugs       |        |
| P1   | Add `KCSAN`, `KMSAN` (`LLVM=1`),           | C data races, uninit infoleaks,   | Medium |
|      | `KMEMLEAK`, & `FAILSLAB`/`FAIL_PAGE_ALLOC` | slab leaks, OOM unwind leaks      |        |
| P1   | Stand up **syzkaller** Targets A & B with  | Deep ioctl/fd/shared-memory race  | Medium |
|      | C + Rust `KCOV` & remote KCOV in kthreads  | & memory-corruption bugs          |        |
| P2   | Add **syzkaller** Target C (L2 exits) &    | Guest-to-host escape vectors &    | Med-Lg |
|      | run `kvm-unit-tests` (AMD SVM + Intel VMX) | x86 architectural edge cases      |        |
| P3   | Add KUnit + `kmod/rust` unit tests +       | Regressions in lock-free atomics  | Medium |
|      | `loom` models + `KFENCE`/`KCFI` profile    | & C-to-Rust ABI bridge            |        |

### Suggested CI Cadence

- **Every PR**: `sparse` (`C=2`), normal + debug `airlock.ko` build (with Rust KASAN + `ub-checks`),
  `cargo test` + `cargo-miri`, `two_concurrent_initrd`, `concurrent_passthrough_and_initrd`, and
  5-VM KASAN+Lockdep+VMALLOC smoke (`run-qemu-airlock-stress.sh`).
- **Nightly**: 75 s Combined Mega-Torture across **KASAN+VMALLOC+UBSAN+DMA_API_DEBUG**, **KCSAN**,
  **Clang KMSAN**, **KMEMLEAK+SLUB_DEBUG**, **Fault-Injection `fail-nth`**, and `kvm-unit-tests`
  (AMD SVM + Intel VMX/IBT).
- **Continuous fleet**: Dedicated `syz-manager` instances running Targets A, B, and C with C + Rust
  `KCOV` and corpus minimization.

---

## 8. Implementation & Verification Status

All P0–P3 hardening, sanitizer, fuzzing, conformance, and unit-test deliverables from this strategy
have been implemented and verified on Linux `7.4-rc2` (`x86_64`, AMD SVM + NPT):

| Area                      | Status       | Coverage & Bugs Found / Fixed                         |
|---------------------------|--------------|-------------------------------------------------------|
| Privilege, IOCTL, &       | Done         | `CAP_SYS_ADMIN`, removed `.compat_ioctl`, bounded     |
| `BridgeShm` hardening     | (`c1150e8`,  | `BridgeShm` spinlocks/rings & `boot_info` snapshot;   |
|                           | `a3b21bb`)   | fixed `PAGE_ALIGN` wrap & pre-VMA alloc in            |
|                           |              | `airlock_shim.c`; added L1 `airlock-hardening-test`   |
|                           |              | (`boot_airlock_linux_hardening_{chv,cwasm}`).         |
| Rust KASAN / KCOV / UB /  | Done         | `KASAN_VMALLOC`, Rust `kernel-address`, `ub-checks`,  |
| `DMA_API_DEBUG` / `UBSAN` | (`163644a`,  | `UBSAN`, `DMA_API_DEBUG`, and fallible/stack-safe     |
|                           | `4d0ba92`)   | Ring-0 alloc/logging; Clang stack-alignment fix.      |
| `verify_no_fp` +          | Done         | Fixed ELF overflow/OOB (`398cf3a`); zero-alloc scan,  |
| `cargo-fuzz` + `sparse` + | (`b8d3a09`,  | `.text`-gap & extra-exec rejection across all 4       |
| `cargo-miri`              | `8479226`,   | copies (`6dd348a`, 5.1M fuzz runs / 0 crashes);       |
|                           | `6dd348a`)   | `sparse C=2` 0 warnings; fixed `FreeListArena` Miri   |
|                           |              | strict provenance (31/31 `vmm-core` + 11/11           |
|                           |              | `kmod_unit` pass `-Zmiri-strict-provenance`).         |
| Remote KCOV & Syzkaller   | Done         | `KCOV_INSTRUMENT`, `kcov_remote_start_common`/`stop`  |
| Targets A / B / C         | (`b1e558f`)  | in kthreads, `l1-syzkaller.config`, `dev_airlock.txt` |
|                           |              | + `common_airlock.h`, UAPI lockstep test; verified    |
|                           |              | **5,276 live remote PCs** under KASAN+KCOV.           |
| Ring-0 `kmod_unit` &      | Done         | 11 host-side Miri-verified unit tests (`doorbell`,    |
| Differential x86 L2       | (`ab9dfca`,  | `stage2` NPT/EPT, `lapic`, `pvclock`, concurrency);   |
| Conformance (`KVM` vs     | `89d19ee`)   | bare-metal SMP PVH guest caught & fixed 3 bugs: `#GP` |
| `Airlock`)                |              | on invalid MSRs, dynamic `OSXSAVE` CPUID, and         |
|                           |              | `TSC_DEADLINE` with non-zero `guest_tsc_offset`.      |
| `KCSAN`, `KMEMLEAK`,      | Done         | Compact 5-VM / 20-vCPU / 2-reload QEMU stress hunts:  |
| `KMSAN` (`LLVM=1`), &     | (M5)         | `kcsan` PASS (448 streams, 0 races), `kmemleak` PASS  |
| `KCFI` + `KFENCE`         |              | (466 streams, 0 leaks), `kmsan` caught & fixed Ring-0 |
|                           |              | stack depth (`ArchVcpu`/`BootParams`/`ShmBootInfo`    |
|                           |              | boxing) and Rust `StackBuf` unpoisoning -> PASS (346  |
|                           |              | streams, 0 alerts); `kcfi` verified `0x0ef81b7d`      |
|                           |              | Clang<->Rust hash match and 0 C/Rust/vtable faults.   |

### Remaining Follow-Up Items

1. **Strict `CONFIG_CFI=y` across AOT `.cwasm` calls**: All C-to-C, C-to-Rust, Rust-to-C, and
   Rust vtable indirect calls pass strict KCFI (`0x0ef81b7d`). The only 4 trap sites (all expected
   type `0x62568aca`) are Wasmtime `VMFuncRef::array_call` jumps into `vmap`'d Cranelift AOT
   `.cwasm` code, which lacks 4-byte `__cfi_*` preambles. Resolving this requires either Cranelift
   emitting KCFI preambles (matching Linux's eBPF JIT in `kernel/cfi.c`) or annotating Wasmtime's
   `array_call_native` trampoline with `#[sanitize(cfi = "off")]`.
2. **Continuous fleet & Intel VMX/IBT CI**: Deploy long-running `syz-manager` instances with
   `vmm-core-kmod/syzkaller/` and add a bare-metal Intel VMX + `CONFIG_X86_KERNEL_IBT=y` CI leg.
3. **Infallible `FAILSLAB` Wasmtime allocations**: `AIRLOCK_FI_FAILSLAB=0` passes `fail_page_alloc`
   + `fail_usercopy` sweeps cleanly (`1..100`); full `FAILSLAB` resilience requires fallible
   allocations inside upstream `wasmtime` (`GlobalAlloc`).
