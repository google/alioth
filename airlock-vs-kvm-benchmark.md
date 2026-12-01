# Nested L2 Alpine Linux Boot Benchmark: Airlock vs. KVM+VFIO

This document compares nested **L2 Alpine Linux** boot latency under **L0 Cloud Hypervisor** with
full PCI passthrough (`virtio-blk` + `virtio-net` behind L0 `virtio-iommu`), contrasting:

1. **Airlock (`airlock.ko`)**: L1 Linux booted from `vmm-core-kmod/l1-guest.config` (no KVM or
   VFIO), loading `airlock.ko`, and running `vmm-io-host-cwasm --airlock` to boot L2.
2. **KVM + VFIO (`cloud-hypervisor-static`)**: L1 Linux booted from the same base kernel config
   plus built-in KVM and VFIO, running `cloud-hypervisor-static` in L1 with VFIO PCI passthrough
   to boot L2.

Because `vmm-core-host` does not implement VFIO PCI passthrough, `cloud-hypervisor-static` v54.1
serves as the KVM+VFIO L1 VMM baseline.

---

## 1. Test Environment & Methodology

- **Host hardware**: AMD Ryzen Threadripper PRO 7985WX (64 cores, `kvm_amd` with `nested=1`).
- **L0 VMM**: `cloud-hypervisor-static` v54.1 (`--cpus boot=4,nested=on`,
  `--memory size=1024M,thp=on`, `--console off --serial tty`, `--disk` raw Alpine image at PCI
  `00:02.0` with `iommu=virtio`, `--net` `puff-tap` at PCI `00:03.0` with `iommu=virtio`).
- **L2 guest**: Linux `7.4.0-rc2-00553-g2800868f6322` (`linux-blobs/bzImage`), `2 vCPUs`,
  `256 MiB` RAM, fresh sparse copy of staged `alpine.raw` per run (identical ext4 state).
- **Measurement window**: Monotonic wall clock (`time.monotonic()`) captured over raw PTY from
  the `BENCH_L2_START` marker (emitted by L1 `/init` right after `insmod airlock.ko` or KVM/VFIO
  device binding verification, immediately before launching the L2 VMM) until `alpine-vm login:`
  appears on serial.
- **Repetitions**: 1 warmup pair (discarded) + 5 measured interleaved pairs (`airlock`, `kvm`, …)
  for both the default verbose cmdline and a `quiet` diagnostic cmdline.

| Component       | Airlock (`airlock.ko`)                | KVM + VFIO (`cloud-hypervisor`)       |
|-----------------|---------------------------------------|---------------------------------------|
| L1 kernel       | `target/airlock/bzImage` built from   | Same base + `CONFIG_KVM=y`,           |
|                 | `x86_64_defconfig` +                  | `CONFIG_KVM_AMD=y`,                   |
|                 | `kvm_guest.config` +                  | `CONFIG_KVM_INTEL=y`,                 |
|                 | `vmm-core-kmod/l1-guest.config`       | `CONFIG_VFIO=y`,                      |
|                 | (no KVM, no VFIO)                     | `CONFIG_VFIO_IOMMU_TYPE1=y`,          |
|                 |                                       | `CONFIG_VFIO_PCI=y`                   |
| L1 cmdline      | `console=ttyS0 rdinit=/init`          | `console=ttyS0 rdinit=/init`          |
|                 | `pci-stub.ids=1af4:1042,1af4:1041,`   | `vfio-pci.ids=1af4:1042,1af4:1041,`   |
|                 | `1af4:1044`                           | `1af4:1044`                           |
|                 |                                       | `vfio_iommu_type1.`                   |
|                 |                                       | `allow_unsafe_interrupts=1` *         |
| L1 pre-start    | `insmod /opt/airlock/airlock.ko`      | Verify `/dev/kvm`, `/dev/vfio/vfio`,  |
| (unmeasured)    |                                       | and `vfio-pci` binding on `00:02.0`   |
|                 |                                       | and `00:03.0`                         |
| L2 VMM command  | `vmm-io-host-cwasm --airlock`         | `cloud-hypervisor-static`             |
| (measured)      | `-c /opt/airlock/vm-l2.toml`          | `--cpus boot=2`                       |
|                 | (`num_cpus = 2`, `mem_size = "256M"`, | `--memory size=256M,thp=on`           |
|                 | `pci = ["00:02.0", "00:03.0"]`)       | `--console off --serial tty`          |
|                 |                                       | `--device .../0000:00:02.0`           |
|                 |                                       | `--device .../0000:00:03.0`           |
| L2 devices      | Passed-through `virtio-blk` +         | Passed-through `virtio-blk` +         |
|                 | `virtio-net`, `16450` UART            | `virtio-net`, `16550A` UART, default  |
|                 |                                       | CHV `virtio-rng`, `rtc_cmos`, and     |
|                 |                                       | `acpi_pm`                             |

*\*Required by Linux `vfio_iommu_type1` because L0 `virtio-iommu` does not advertise hardware
interrupt remapping (`IOMMU_CAP_INTR_REMAP`).*

---

## 2. Primary Benchmark: Default Cmdline (`console=ttyS0 root=/dev/vda3 rw`)

Matches `vm_scripts/run-airlock-linux-alpine.sh --vmm chv --passthrough-all`. All 10 measured
runs (5 Airlock + 5 KVM) succeeded cleanly.

| Metric                | Air Med   | Air Mean (SD)  | KVM Med   | KVM Mean (SD)  | Delta (A/K)    |
|-----------------------|-----------|----------------|-----------|----------------|----------------|
| `TOTAL_L2_boot`       | 4213.9 ms | 4023.3 (493.0) | 4377.4 ms | 4398.6 (262.8) | -163.5 (0.96x) |
| (`START` -> `login`)  |           |                |           |                |                |
| `VMM_to_L2_kernel`    |  268.9 ms |  265.5 (5.2)   |  151.9 ms |  153.0 (2.6)   | +116.9 (1.77x) |
| (`START` -> banner)   |           |                |           |                |                |
| `L2_kernel_to_openrc` | 1184.8 ms | 1277.5 (366.7) | 1583.5 ms | 1708.0 (228.0) | -398.7 (0.75x) |
| (*N=4 Airlock*) *     |           |                |           |                |                |
| `L2_kernel_to_login`  | 3953.4 ms | 3757.8 (495.6) | 4221.8 ms | 4245.6 (263.6) | -268.4 (0.94x) |
| `L1_to_L2_start`      |  499.7 ms |  502.3 (9.5)   |  549.9 ms |  553.5 (8.3)   |  -50.2 (0.91x) |
| (L0 boot -> `START`)  |           |                |           |                |                |
| `TOTAL_L0_to_login`   | 4713.5 ms | 4525.6 (494.0) | 4923.4 ms | 4952.1 (265.4) | -209.9 (0.96x) |

*\*In Airlock run 5, a kernel `printk` line interleaved mid-word (`Ope[...]nRC`), so OpenRC
timestamp extraction matched 4 of 5 Airlock runs.*

---

## 3. Diagnostic Benchmark: `quiet` L2 Cmdline (`console=ttyS0 root=/dev/vda3 rw quiet`)

Suppressing L2 kernel `printk` traffic isolates VMM initialization, kernel boot, and userspace
init from serial port emulation differences. All 10 measured runs succeeded cleanly.

| Metric (`quiet`)     | Air Med   | Air Mean (SD)  | KVM Med   | KVM Mean (SD)  | Delta (A/K)    |
|----------------------|-----------|----------------|-----------|----------------|----------------|
| `L2_start_to_openrc` |  454.5 ms |  455.6 (5.6)   |  381.1 ms |  380.7 (5.2)   |  +73.4 (1.19x) |
| (VMM + L2 kernel)    |           |                |           |                |                |
| `TOTAL_L2_boot`      | 3175.4 ms | 3097.9 (378.4) | 2568.6 ms | 2692.2 (359.2) | +606.8 (1.24x) |
| (`START` -> `login`) |           |                |           |                |                |
| `L1_to_L2_start`     |  498.3 ms |  498.5 (4.6)   |  554.0 ms |  553.2 (2.8)   |  -55.7 (0.90x) |
| `TOTAL_L0_to_login`  | 3678.1 ms | 3596.4 (379.1) | 3120.1 ms | 3245.4 (358.9) | +557.9 (1.18x) |

---

## 4. Per-Run Measurements (`TOTAL_L2_boot` & `quiet` Time to OpenRC)

| Run     | Air Default | KVM Default | Air Quiet   | KVM Quiet   | Quiet->OpenRC (A/K) |
|---------|-------------|-------------|-------------|-------------|---------------------|
| Warmup* | 4590.9 ms   | 4725.8 ms   | 3033.3 ms   | 3171.8 ms   | 460.3 / 381.2 ms    |
| Run 1   | 4213.9 ms   | 4837.1 ms   | 3457.2 ms   | 3174.0 ms   | 463.7 / 384.1 ms    |
| Run 2   | 3758.0 ms   | 4377.4 ms   | 3175.4 ms   | 2959.8 ms   | 454.3 / 374.9 ms    |
| Run 3   | 3290.9 ms   | 4154.1 ms   | 2593.1 ms   | 2355.4 ms   | 448.3 / 375.9 ms    |
| Run 4   | 4466.3 ms   | 4245.9 ms   | 3432.3 ms   | 2568.6 ms   | 454.5 / 381.1 ms    |
| Run 5   | 4387.6 ms   | 4378.6 ms   | 2831.6 ms   | 2403.1 ms   | 457.1 / 387.2 ms    |

*\*Warmup runs are shown for completeness and excluded from the summary statistics above.*

---

## 5. Phase-by-Phase Trace & Analysis

Line-by-line monotonic serial tracing of a `quiet` boot shows where time and variance originate:

| Boot Phase                   | Airlock (ms) | KVM+VFIO (ms) | Delta (A - K) | Notes              |
|------------------------------|--------------|---------------|---------------|--------------------|
| `BENCH_L2_START` -> `OpenRC` |  456.4       |  379.2        |   +77.2       | VMM init + kernel  |
| `OpenRC` -> `lo ... [ ok ]`  |  632.8       |  538.0        |   +94.8       | mdev, fsck, mounts |
| `eth0 ... [ ok ]`            | 1231.3       | 2235.7        | -1004.4       | High-variance wait |
|                              |              |               |               | (1.2-2.2 s jitter) |
| Post-`eth0` -> `login:`      |  239.4       |  227.3        |   +12.1       | rng, syslog, sshd  |
| Total excl. `eth0` wait      | 1328.6       | 1144.5        |  +184.1       | Deterministic core |
| Total incl. `eth0` wait      | 2559.9       | 3380.2        |  -820.3       | Single trace pair  |

### Key Takeaways

1. **VMM startup (`+117 ms` on Airlock)**: Airlock takes ~269 ms vs. ~152 ms for
   `cloud-hypervisor-static` to reach the first L2 kernel banner (`SD < 6 ms` for both), due to
   `.cwasm` deserialization, `vmap` W^X code publishing, and Ring-0 pinning/Stage-2/IOMMU setup.
2. **Pure L2 kernel boot (`~44 ms` faster on Airlock)**: Under `quiet`, total time to `OpenRC` is
   454.5 ms (Airlock) vs. 381.1 ms (KVM+CHV) — only **+73.4 ms** net for Airlock despite the
   +117 ms VMM startup cost. Subtracting VMM init, L2 kernel boot itself is ~186 ms on Airlock
   vs. ~229 ms on KVM+CHV (CHV always attaches an extra `virtio-rng` PCI device plus `rtc_cmos`
   and `acpi_pm`).
3. **Why Airlock wins on the default verbose boot**: Unsuppressed `console=ttyS0` `printk` adds
   ~1.2-1.5 s overall and penalizes CHV more (~650 ms extra during kernel boot) because CHV
   emulates a synchronous Ring-3 `16550A` UART and prints ~50 extra boot lines (`x86/fpu` xstate,
   `virtio-rng`, etc.), whereas Airlock's `16450` UART streams through `BridgeShm`.
4. **`eth0` bringup dominates end-to-end latency and variance**: Alpine's `Starting networking ...
   eth0` blocks for **1.2-2.2 seconds** with large run-to-run jitter (+/-360-490 ms SD) in both
   modes, accounting for 35-65% of total boot time.
5. **Leaner L1 kernel**: Airlock's KVM/VFIO-free L1 kernel (including `insmod airlock.ko`) boots
   **~50-56 ms faster** than the KVM+VFIO L1 kernel (499 ms vs. 550-554 ms to `BENCH_L2_START`).
6. **Bottom line**: With passthrough devices, L2 Alpine boots on Airlock at essentially **parity
   with KVM+VFIO (Cloud Hypervisor)** — slightly faster in the default verbose scenario (4.21 s
   vs. 4.38 s median), and ~73 ms slower to `/sbin/init` (~184 ms slower excluding `eth0` wait)
   under `quiet` boot, with most of that small delta attributable to one-time Airlock VMM startup.
