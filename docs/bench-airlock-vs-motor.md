# Nested 8-VM Benchmark: Airlock (Linux L1) vs. Motor OS VMM (L1)

Head-to-head nested virtualization benchmark comparing **Airlock** (`vmm-core` in Linux Ring 0
via `airlock.ko`, `vmm-io` in Linux Ring 3 via `vmm-io-host-cwasm`) against **Motor OS VMM**
(`vmm-core` in Motor OS Ring 0, `vmm-io` in Motor OS Ring 3 via `motor-io-host-cwasm`), booting
**8 concurrent Linux L2 VMs** followed by **8 concurrent PVH unikernel L2 VMs** and cleanly shutting
down each wave.

*(For 128-VM Airlock vs. KVM vs. 50/50 Mixed nested results on AMD & Intel, see
`tests/2026-12-07-bench.md`.)*

---

## 1. At-a-Glance Summary (AMD Zen 4, 8x L2 VMs, `5s` Steady Sample)

```text
+-----------------------------------+-----------------------+-----------------------+
| L1 Baseline (16 vCPU, 4096 MiB)   | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| L1 boot to benchmark ready        | 0.25 s                | 0.33 s                |
| L1 base L0 RSS / PSS              | 339.7 / 339.7 MiB     | 50.0 / 50.0 MiB       |
| L1 base internal memory used      | 201.1 MiB             | 29.9 MiB              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 1: 8x L2 Linux (2c, 256M)   | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 325 / 311 / 324 / 325 | 567 / 536 / 546 / 564 |
| Boot CPU L0 / L1 (s)              | 3.01 / 2.91           | 5.47 / 5.57           |
| Idle CPU L0 (%/1core)             | 1.80%                 | 52.16%                |
| Idle CPU L1 (%/1core)             | 10.20%                | 48.56%                |
| Idle CPU/VM L0 / L1 (%)           | 0.22% / 1.27%         | 6.52% / 6.07%         |
| Mem steady L0 RSS (MiB)           | 1037.7                | 2674.0                |
| Mem delta L0 RSS / PSS (MiB)      | 698.0 / 698.0         | 2624.0 / 2624.0       |
| Mem delta L1 total (MiB)          | 733.7                 | 2372.0                |
| Mem/VM L0 PSS / L1 (MiB)          | 87.2 / 91.7           | 328.0 / 296.5         |
| L1 mem after shutdown (MiB)       | 230.1                 | 57.7                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 60 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 2: 8x L2 PVH (2c, 256M)     | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 19 / 15 / 17 / 19     | 166 / 155 / 159 / 164 |
| Boot CPU L0 / L1 (s)              | 0.16 / 0.15           | 1.76 / 1.76           |
| Idle CPU L0 (%/1core)             | 1.40%                 | 49.33%                |
| Idle CPU L1 (%/1core)             | 1.80%                 | 45.78%                |
| Idle CPU/VM L0 / L1 (%)           | 0.17% / 0.22%         | 6.17% / 5.72%         |
| Mem steady L0 RSS (MiB)           | 1051.7                | 2678.0                |
| Mem delta L0 RSS / PSS (MiB)      | 14.0 / 14.0           | 4.0 / 4.0             |
| Mem delta L1 total (MiB)          | 214.4                 | 2269.8                |
| Mem/VM L0 PSS / L1 (MiB)          | 1.8 / 26.8            | 0.5 / 283.7           |
| L1 mem after shutdown (MiB)       | 219.3                 | 64.2                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 60 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+
```

---

## 2. Key Findings

- **L1 footprint:** Motor OS L1 starts with a much smaller base footprint (`29.9 MiB` L1 used /
  `50.0 MiB` L0 RSS) than Linux + initramfs + `airlock.ko` (`201.1 MiB` L1 used / `339.7 MiB` L0
  RSS).
- **Boot latency & boot CPU:**
  - **8x Linux:** Airlock boots all 8 VMs concurrently in **`325 ms`** wall (`3.01 s` L0 CPU) vs.
    Motor OS's **`567 ms`** (`5.47 s` L0 CPU) — `1.74x` faster wall time and `45%` less CPU.
  - **8x PVH:** Airlock boots all 8 VMs concurrently in **`19 ms`** wall (`17 ms` median,
    `0.16 s` L0 CPU) vs. Motor OS's **`166 ms`** (`159 ms` median, `1.76 s` L0 CPU) — `8.7x` faster
    wall time and `11x` less CPU. The gap is driven primarily by `motor-io-host` eagerly zeroing
    and pinning all `256 MiB` of guest RAM per VM (`2048 MiB` across 8 VMs) before `create_vm`,
    whereas Linux Airlock demand-pages guest RAM lazily.
- **Steady-state idle CPU:**
  - Airlock idles at **`1.4%–1.8%`** of 1 host core across 8 VMs (`~0.17%–0.22%/VM` on L0).
  - Motor OS idles at **`49.3%–52.2%`** of 1 host core across 8 VMs (`~6.2%–6.5%/VM` on L0;
    `45.8%–48.6%` inside L1). This comes from Motor OS's fixed `200 us` `Scheduler::halt_poll`
    spin after every job wakeup (such as guest timer ticks), whereas `airlock.ko` uses adaptive
    halt-polling that shrinks to `0 ns` on idle timers.
- **Memory usage & reclamation:**
  - Under Airlock, demand-paged L1 memory is **`91.7 MiB/VM`** for Linux and **`26.8 MiB/VM`** for
    PVH. Under Motor OS, eager guest-RAM pinning consumes **`296.5 MiB/VM`** (Linux) and
    **`283.7 MiB/VM`** (PVH).
  - Phase 2 L0 RSS delta is small (`14.0 MiB` Airlock / `4.0 MiB` Motor OS) because L1 reuses
    guest physical pages already faulted in from L0 during Phase 1; `Mem delta L1 total` reflects
    actual per-phase allocation.
  - Both hypervisors cleanly reclaim memory after shutdown (`230.1 -> 219.3 MiB` on Airlock;
    `57.7 -> 64.2 MiB` on Motor OS, down from `2402 MiB` peak).
- **Shutdown:** All 8 VMs shut down cleanly (`8/8` exit code `0`) in `20 ms` on Airlock and
  `60 ms` on Motor OS across both phases.

---

## 3. Environment & How to Reproduce

- **Date:** `2026-12-11`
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
cargo test --release -p vmm-tests --test bench_airlock_vs_motor -- --nocapture
```

| Env Variable        | Default                                         | Purpose                 |
|---------------------|-------------------------------------------------|-------------------------|
| `BENCH_L1`          | `both` (`airlock`, `motor`, or `both`)          | Select L1 hypervisor(s) |
| `BENCH_NUM_VMS`     | `8`                                             | Concurrent L2 VMs/phase |
| `BENCH_L2_CPUS`     | `2`                                             | vCPUs per L2 VM         |
| `BENCH_L2_MEM_MIB`  | `256`                                           | RAM (MiB) per L2 VM     |
| `BENCH_SAMPLE_SECS` | `5`                                             | Steady idle sample (s)  |
| `PVH_IMAGE`         | *(unset — optional)*                            | Path to PVH guest image |
