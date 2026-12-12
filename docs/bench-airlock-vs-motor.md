# Nested 8-VM Benchmark: Airlock (Linux L1) vs. Motor OS VMM (L1)

Head-to-head nested virtualization benchmark comparing **Airlock** (`vmm-core` in Linux Ring 0
via `airlock.ko`, `vmm-io` in Linux Ring 3 via `vmm-io-host-cwasm`) against **Motor OS VMM**
(`vmm-core` in Motor OS Ring 0, `vmm-io` in Motor OS Ring 3 via `motor-io-host-cwasm`), booting
**8 concurrent Linux L2 VMs** followed by **8 concurrent PVH unikernel L2 VMs** and cleanly shutting
down each wave.

*(For 128-VM Airlock vs. KVM vs. 50/50 Mixed nested results on AMD & Intel, see
`tests/2026-12-07-bench.md`.)*

---

## 1. At-a-Glance Summary (AMD Zen 4, 8x L2 VMs, `15s` Steady Sample)

```text
+-----------------------------------+-----------------------+-----------------------+
| L1 Baseline (16 vCPU, 4096 MiB)   | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| L1 boot to benchmark ready        | 0.25 s                | 0.32 s                |
| L1 base L0 RSS / PSS              | 335.7 / 335.7 MiB     | 43.9 / 43.9 MiB       |
| L1 base internal memory used      | 205.7 MiB             | 30.0 MiB              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 1: 8x L2 Linux (2c, 256M)   | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 325 / 308 / 317 / 324 | 543 / 491 / 521 / 542 |
| Boot CPU L0 / L1 (s)              | 3.03 / 2.90           | 4.60 / 4.29           |
| Idle CPU L0 (%/1core)             | 1.07%                 | 0.93%                 |
| Idle CPU L1 (%/1core)             | 18.40%                | 0.62%                 |
| Idle CPU/VM L0 / L1 (%)           | 0.13% / 2.30%         | 0.12% / 0.08%         |
| Mem steady L0 RSS (MiB)           | 1035.7                | 2672.0                |
| Mem delta L0 RSS / PSS (MiB)      | 700.0 / 700.0         | 2626.0 / 2626.0       |
| Mem delta L1 total (MiB)          | 721.7                 | 2371.8                |
| Mem/VM L0 PSS / L1 (MiB)          | 87.5 / 90.2           | 328.3 / 296.5         |
| L1 mem after shutdown (MiB)       | 211.8                 | 57.8                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 65 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 2: 8x L2 PVH (2c, 256M)     | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 17 / 13 / 15 / 17     | 190 / 159 / 175 / 190 |
| Boot CPU L0 / L1 (s)              | 0.15 / 0.14           | 1.66 / 1.23           |
| Idle CPU L0 (%/1core)             | 1.27%                 | 1.07%                 |
| Idle CPU L1 (%/1core)             | 2.73%                 | 0.71%                 |
| Idle CPU/VM L0 / L1 (%)           | 0.16% / 0.34%         | 0.13% / 0.09%         |
| Mem steady L0 RSS (MiB)           | 1043.7                | 2678.0                |
| Mem delta L0 RSS / PSS (MiB)      | 8.0 / 8.0             | 6.0 / 6.0             |
| Mem delta L1 total (MiB)          | 217.3                 | 2269.5                |
| Mem/VM L0 PSS / L1 (MiB)          | 1.0 / 27.2            | 0.8 / 283.7           |
| L1 mem after shutdown (MiB)       | 217.3                 | 64.1                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 40 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+
```

---

## 2. Key Findings

- **L1 footprint:** Motor OS L1 starts with a much smaller base footprint (`30.0 MiB` L1 used /
  `43.9 MiB` L0 RSS) than Linux + initramfs + `airlock.ko` (`205.7 MiB` L1 used / `335.7 MiB` L0
  RSS).
- **Steady-state idle CPU (Motor OS now beats Airlock on both L0 and L1):**
  - **8x Linux:** Motor OS idles at **`0.93%`** L0 / **`0.62%`** L1 of 1 core (`0.12%` / `0.08%`
    per VM), beating Airlock's **`1.07%`** L0 / **`18.40%`** L1 (`0.13%` / `2.30%` per VM).
  - **8x PVH:** Motor OS idles at **`1.07%`** L0 / **`0.71%`** L1 of 1 core (`0.13%` / `0.09%`
    per VM), beating Airlock's **`1.27%`** L0 / **`2.73%`** L1 (`0.16%` / `0.34%` per VM).
  - Driven by Motor OS scheduler & Ring-0 VMM optimizations: adaptive `Scheduler::halt_poll`
    (`0–200 us`), tickless BSP idle (`1 Hz`) and tickless AP vCPU wakeups, local-CPU timer
    wakeups (`wake_by_timeout`), `MOTURUS_STDIO_NO_TERMINAL=true` for piped child hosts,
    `L0->L1` and `L1->L2` KVM `PV_EOI`, once-per-CPU host `VMSAVE`, hoisted `MSR_TSC_AUX`, lazy
    FPU/`XCR0` (`fxsave64` when `guest_xcr0 == 0x1`), VMCB `clean_bits`, and coalesced
    `VMLOAD`/`VMSAVE` across fast local exits (`TSC_DEADLINE`, `EOI`, `CPUID`, `VINTR`).
- **Boot latency & boot CPU:**
  - **8x Linux:** Airlock boots all 8 VMs concurrently in **`325 ms`** wall (`3.03 s` L0 CPU) vs.
    Motor OS's **`543 ms`** (`4.60 s` L0 CPU).
  - **8x PVH:** Airlock boots all 8 VMs concurrently in **`17 ms`** wall (`15 ms` median,
    `0.15 s` L0 CPU) vs. Motor OS's **`190 ms`** (`175 ms` median, `1.66 s` L0 CPU). The gap is
    driven primarily by `motor-io-host` eagerly zeroing and pinning all `256 MiB` of guest RAM
    per VM (`2048 MiB` across 8 VMs) before `create_vm`, whereas Linux Airlock demand-pages guest
    RAM lazily.
- **Memory usage & reclamation:**
  - Under Airlock, demand-paged L1 memory is **`90.2 MiB/VM`** for Linux and **`27.2 MiB/VM`** for
    PVH. Under Motor OS, eager guest-RAM pinning consumes **`296.5 MiB/VM`** (Linux) and
    **`283.7 MiB/VM`** (PVH).
  - Phase 2 L0 RSS delta is small (`8.0 MiB` Airlock / `6.0 MiB` Motor OS) because L1 reuses
    guest physical pages already faulted in from L0 during Phase 1; `Mem delta L1 total` reflects
    actual per-phase allocation.
  - Both hypervisors cleanly reclaim memory after shutdown (`211.8 -> 217.3 MiB` on Airlock;
    `57.8 -> 64.1 MiB` on Motor OS, down from `2402 MiB` peak).
- **Shutdown:** All 8 VMs shut down cleanly (`8/8` exit code `0`) in `20 ms` on Airlock and
  `40–65 ms` on Motor OS across both phases.

---

## 3. Environment & How to Reproduce

- **Date:** `2026-12-12`
- **L0 Host:** AMD Ryzen Threadripper PRO 7985WX (64 physical CPUs, Zen 4, `kvm_amd`), Linux
  `7.1.6`, `cloud-hypervisor-static` (`nested=on`, `thp=on`).
- **L1 Hypervisors:** `16` vCPUs, `4096 MiB` RAM each:
  - **Airlock L1:** Linux `7.4` L1 kernel + `airlock.ko` (Ring 0) + `vmm-io-host-cwasm` (Ring 3)
    running `vmm-core-motor.cwasm` and `vmm-io.cwasm`.
  - **Motor OS L1:** Motor OS kernel (Ring 0 SVM/VMX VMM + Wasmtime) + `motor-io-host-cwasm`
    (Ring 3) running `vmm-core.cwasm` and `vmm-io.cwasm`.
- **L2 Guests (`8` concurrent VMs/phase, `2` vCPUs, `256 MiB` RAM, zero virtio devices):**
  - **Linux:** `.deps/guest-images/bzImage` + `initramfs.cpio.gz`, readiness marker
    `BusyBox initramfs booted successfully in WASM VMM!`, shutdown via `poweroff -f`.
  - **PVH unikernel:** PVH Valkey unikernel (`--port 0 --unixsocket`),
    readiness marker `Ready to accept connections unix` via PIO `0xe9` (`rep outsb`), clean
    shutdown via `[0x02, 'q']` (`VMM_ESCAPE_BYTE=0x02`).
- **Command (runnable directly without an agent):**

```sh
BENCH_SAMPLE_SECS=15 cargo test --release -p vmm-tests --test bench_airlock_vs_motor -- --nocapture
```

| Env Variable        | Default                                         | Purpose                 |
|---------------------|-------------------------------------------------|-------------------------|
| `BENCH_L1`          | `both` (`airlock`, `motor`, or `both`)          | Select L1 hypervisor(s) |
| `BENCH_NUM_VMS`     | `8`                                             | Concurrent L2 VMs/phase |
| `BENCH_L2_CPUS`     | `2`                                             | vCPUs per L2 VM         |
| `BENCH_L2_MEM_MIB`  | `256`                                           | RAM (MiB) per L2 VM     |
| `BENCH_SAMPLE_SECS` | `5`                                             | Steady idle sample (s)  |
| `PVH_IMAGE`         | *(unset — optional)*                            | Path to PVH guest image |
