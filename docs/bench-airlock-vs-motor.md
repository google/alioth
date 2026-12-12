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
| L1 boot to benchmark ready        | 0.26 s                | 0.61 s                |
| L1 base L0 RSS / PSS              | 341.7 / 341.7 MiB     | 44.0 / 43.9 MiB       |
| L1 base internal memory used      | 203.4 MiB             | 30.3 MiB              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 1: 8x L2 Linux (2c, 256M)   | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 324 / 311 / 320 / 323 | 393 / 372 / 380 / 392 |
| Boot CPU L0 / L1 (s)              | 3.00 / 2.91           | 3.30 / 3.00           |
| Idle CPU L0 (%/1core)             | 1.00%                 | 1.13%                 |
| Idle CPU L1 (%/1core)             | 7.47%                 | 0.67%                 |
| Idle CPU/VM L0 / L1 (%)           | 0.12% / 0.93%         | 0.14% / 0.08%         |
| Mem steady L0 RSS (MiB)           | 1037.7                | 818.0                 |
| Mem delta L0 RSS / PSS (MiB)      | 696.0 / 696.0         | 772.0 / 772.0         |
| Mem delta L1 total (MiB)          | 723.6                 | 774.7                 |
| Mem/VM L0 PSS / L1 (MiB)          | 87.0 / 90.4           | 96.5 / 96.8           |
| L1 mem after shutdown (MiB)       | 206.4                 | 75.9                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 40 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+

+-----------------------------------+-----------------------+-----------------------+
| Phase 2: 8x L2 PVH (2c, 256M)     | Airlock (Linux L1)    | Motor OS VMM (L1)     |
+-----------------------------------+-----------------------+-----------------------+
| Boot wall / min / med / max (ms)  | 18 / 14 / 15 / 17     | 44 / 36 / 40 / 41     |
| Boot CPU L0 / L1 (s)              | 0.15 / 0.16           | 0.33 / 0.23           |
| Idle CPU L0 (%/1core)             | 1.27%                 | 1.07%                 |
| Idle CPU L1 (%/1core)             | 14.73%                | 0.67%                 |
| Idle CPU/VM L0 / L1 (%)           | 0.16% / 1.84%         | 0.13% / 0.08%         |
| Mem steady L0 RSS (MiB)           | 1045.7                | 830.0                 |
| Mem delta L0 RSS / PSS (MiB)      | 8.0 / 8.0             | 10.0 / 10.0           |
| Mem delta L1 total (MiB)          | 215.5                 | 246.4                 |
| Mem/VM L0 PSS / L1 (MiB)          | 1.0 / 26.9            | 1.2 / 30.8            |
| L1 mem after shutdown (MiB)       | 202.6                 | 87.0                  |
| Shutdown wall / ok (ms)           | 20 (8/8)              | 20 (8/8)              |
+-----------------------------------+-----------------------+-----------------------+
```

---

## 2. Key Findings

- **L1 footprint & steady L0 RSS:** Motor OS L1 starts with a `~7x` smaller base footprint
  (`30.3 MiB` L1 / `44.0 MiB` L0 RSS vs. Airlock's `203.4 MiB` L1 / `341.7 MiB` L0 RSS) and keeps
  total L0 RSS **`~216–220 MiB` smaller** than Airlock under both 8-VM workloads (`818.0` vs.
  `1037.7 MiB` for Linux; `830.0` vs. `1045.7 MiB` for PVH).
- **Steady-state idle CPU:**
  - **8x Linux:** Motor OS idles at **`1.13%`** L0 / **`0.67%`** L1 of 1 core (`0.14%` / `0.08%`
    per VM), matching Airlock on L0 (`1.00%`) and beating it by **`11x`** on L1 (`7.47%`).
  - **8x PVH:** Motor OS idles at **`1.07%`** L0 / **`0.67%`** L1 (`0.13%` / `0.08%` per VM),
    beating Airlock on both L0 (`1.27%`) and L1 (`14.73%`, **`22x`** lower).
  - Driven by Motor OS scheduler & Ring-0 VMM optimizations: adaptive `Scheduler::halt_poll`
    (`0–200 us`), tickless BSP idle (`1 Hz`) and tickless AP vCPU wakeups, local-CPU timer
    wakeups (`wake_by_timeout`), `MOTURUS_STDIO_NO_TERMINAL=true`, `L0->L1` and `L1->L2` KVM
    `PV_EOI`, once-per-CPU host `VMSAVE`, hoisted `MSR_TSC_AUX`, lazy FPU/`XCR0` (`fxsave64` when
    `guest_xcr0 == 0x1`), VMCB `clean_bits`, and coalesced `VMLOAD`/`VMSAVE` across fast exits.
- **Boot latency & boot CPU:**
  - **8x Linux:** Motor OS boots all 8 VMs concurrently in **`393 ms`** wall (`380 ms` median,
    `3.00 s` L1 CPU — within `3%` of Airlock's `2.91 s` L1 CPU / `324 ms` wall), down from
    `543 ms` (`4.29 s` L1 CPU) prior to boot optimizations.
  - **8x PVH:** Motor OS boots all 8 VMs concurrently in **`44 ms`** wall (`40 ms` median,
    `0.23 s` L1 / `0.33 s` L0 CPU), **`4.3x` faster** in wall time and **`5x` lower** in boot CPU
    than before (`190 ms` wall / `1.66 s` L0 CPU), approaching Airlock (`18 ms` wall / `0.15 s`
    L0 CPU).
  - Driven by lazy 2 MiB huge-page demand-faulted guest RAM & Stage-2 NPT/EPT (`LazySharedRam`),
    `rep stosq` `zero_page`, Ring-0 single-flight read-only artifact caching (`vmm_cache:` for
    shared `RO`/`R+X`-mapped `vmm-io.cwasm`, `vmm-core.cwasm`, and boot payloads), demand-growing
    batched `MotorLinearMemory` + cached `Linker` + reused `init`/`rx` Wasm store, immediate boot
    payload release after `vmm_init`, buffered Ring-3 serial TX, `TOKIO_WORKER_THREADS=1`, and
    trimmed Motor OS WASI preopen probes.
- **Memory usage & reclamation:**
  - Demand-paged per-VM L1 memory on Motor OS dropped **`3.1x`** on Linux (`296.5 -> 96.8 MiB`,
    vs. Airlock `90.4 MiB`) and **`9.2x`** on PVH (`283.7 -> 30.8 MiB`, vs. Airlock
    `26.9 MiB`).
  - Phase 2 L0 RSS delta is small (`8.0 MiB` Airlock / `10.0 MiB` Motor OS) because L1 reuses
    guest physical pages already faulted in from L0 during Phase 1; `Mem delta L1 total` reflects
    actual per-phase allocation.
  - Both hypervisors cleanly reclaim memory after shutdown (`206.4 -> 202.6 MiB` on Airlock;
    `75.9 -> 87.0 MiB` on Motor OS, retaining only bounded shared boot/module caches).
- **Shutdown:** All 8 VMs shut down cleanly (`8/8` exit code `0`) in `20 ms` on Airlock and
  `20–40 ms` on Motor OS across both phases.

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
