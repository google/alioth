# Repository Guide (`airlock-repo` / `alioth-vmm`)

This repository develops **WASM VMM / Airlock**: a split WebAssembly virtual machine monitor
(`vmm-core` + `vmm-io`) running on Linux Ring-3 KVM, Motor OS Ring-0, and the KVM-independent
Linux Ring-0 kernel module **`airlock.ko`**, together with minimal patch series for upstream
Wasmtime and the Linux `arch/x86/virt/` multi-hypervisor arbiter that lets Airlock and KVM run
concurrently on the same host.

---

## 1. Repository Layout (Option C: Self-Contained + Optional Nested Overlay)

| Path                  | Tracked?   | Role                                                     |
|-----------------------|------------|----------------------------------------------------------|
| `vmm-core/`, `vmm-io/`| Public git | Split Wasm VMM (`wasm32-unknown-unknown` `#![no_std]`    |
|                       |            | chipset + `wasm32-wasip1` VirtIO I/O plane).             |
| `vmm-{core,io}-host/` | Public git | Linux Ring-3 KVM core host and Ring-3 I/O host           |
|                       |            | (`vmm-io-host-cwasm --airlock` for `/dev/airlock`).      |
| `vmm-core-kmod/`      | Public git | Linux Ring-0 `airlock.ko` (Rust + thin C Kbuild shim),   |
|                       |            | `build.sh`, and `l1-guest.config`.                       |
| `tests/`,             | Public git | Motor OS Ring-0 VMM (`tests/kernel/`), end-to-end VM     |
| `vm_scripts/`         |            | integration suite (`boot_vms`), and benchmark scripts.   |
| `deps.toml`, `xtask/` | Public git | Declarative upstream dependency manifest and std-only    |
| `scripts/bootstrap.sh`|            | Rust orchestrator (`cargo xtask deps {sync,export}`).    |
| `patches/`            | Public git | Minimal `git format-patch` series for `wasmtime/` (3     |
|                       |            | commits) and `linux-7.4/` (2 commits); `motor-os/` (0).  |
| `docs/`               | Public git | Repo layout & design docs (see also `README.md` and      |
|                       |            | `architecture.md`).                                      |
| `.deps/`              | Gitignored | Materialized patched upstream trees (`wasmtime`,         |
|                       |            | `linux-7.4`, `motor-os`, `motor-wasmtime`, blobs, etc.). |
| `.cargo/config.toml`  | Public git | Defines `[alias] xtask` (`[patch]` paths live in         |
|                       |            | `Cargo.toml`s so `--manifest-path` works from any cwd).  |
| `internal/`           | Gitignored | Optional independent nested git repository for private   |
|                       | (nested)   | overlays (`deps.toml`, patches, docs); auto-merged by    |
|                       |            | `cargo xtask`. See `internal/AGENTS.md` if present.      |

---

## 2. Architecture & Key Invariants

- **Split Wasm VMM:** `vmm-core` (`wasm32-unknown-unknown`, `#![no_std] + alloc`, zero WASI)
  handles chipset, ACPI, PCIe, `IoApic`, and fallback MMIO decoding; `vmm-io` (`wasm32-wasip1`)
  handles userspace VirtIO I/O and console traffic over a lock-free shared-memory ring
  (`BridgeShm`). The same `.wasm`/`.cwasm` modules run across all three hypervisor backends.
- **Ring-0 `airlock.ko` (`vmm-core-kmod/`):**
  - Embeds `#![no_std]` Wasmtime directly in Linux Ring-0 alongside native **AMD SVM** (NPT,
    ASID) and **Intel VT-x/VMX** (EPT, VPID, host VMCS caching, lazy `VMREAD`, deferred
    `user_return_notifier` SYSCALL MSRs, `preempt_notifier` VMX hoist with `load_fixmap_gdt()`
    and no `SIDT`/`LIDT`, and PIR-staged hardware APICv + x2APIC virtualization).
  - **Zero FP/SIMD invariant:** Compiled Rust/Wasmtime object code in `airlock.ko` must contain
    zero FP/SIMD instructions outside explicit guest XSTATE save/restore inline asm (enforced
    by `objdump` in `vmm-core-kmod/build.sh`).
- **KVM Coexistence & HLT/FPU Parity (`patches/linux-7.4/`):**
  - `arch/x86/virt/hw.c` and `arch/x86/include/asm/virt.h` (`X86_VIRT_ARBITER_API`) arbitrate
    `VMXON`/`EFER.SVME` refcounting, `HSAVE`, `ASID`/`VPID` partitioning, emergency disable,
    and lazy per-CPU handoff (`x86_virt_claim_cpu()`).
  - `arch/x86/kernel/fpu/core.c` and `arch/x86/include/asm/fpu/api.h`
    (`X86_KERNEL_FPU_GUEST_API`) provide `kernel_fpu_begin_guest()` / `kernel_fpu_end_guest()`
    so `airlock-vcpu` kthreads skip `XRSTOR64` across sleeps/exits on the same CPU (with an
    `#ifdef` fallback for stock kernels). Paired with KVM-matching adaptive `HLT` halt-polling
    (`halt_poll_ns=200000`).
- **Motor OS Ring-0 VMM (`tests/kernel/`):** Implements both AMD SVM and Intel VMX nested
  hypervisor backends for the Motor OS guest kernel tests (`boot_nested_*`).

---

## 3. Dependency, Build, Test, and Benchmark Workflows

All commands run from the repository root (`airlock-repo/`):

- **First-time clone bootstrap & dependency status:**
  ```sh
  ./scripts/bootstrap.sh
  cargo xtask deps status
  cargo xtask deps sync --profile airlock     # or --profile all / motor
  ```
- **Iterating on an upstream patch (e.g. `wasmtime` or `linux-7.4`):**
  ```sh
  # Edit and commit inside `.deps/<name>/`, then export back into `patches/<name>/`:
  cargo xtask deps export linux-7.4
  ```
- **Build L1 kernel + `airlock.ko`:**
  ```sh
  ./vmm-core-kmod/build.sh                    # defaults LINUX_SRC to .deps/linux-7.4
  # Or against an existing kernel build tree:
  ./vmm-core-kmod/build.sh --kmod-only --kdir /lib/modules/$(uname -r)/build
  ```
- **Build static musl Linux hosts & test binaries:**
  ```sh
  cargo build --release --target=x86_64-unknown-linux-musl
  cargo test --release --target=x86_64-unknown-linux-musl -p vmm-tests --no-run
  ```
- **Unit tests & Miri:**
  ```sh
  cargo test -p vmm-core
  cargo test -p vmm-tests --lib
  cargo +nightly-2025-12-28 miri test -p vmm-core
  ```
- **Full verification suite (optional `internal/full-test.sh`, unit/integration, Miri, fuzzers,
  sanitizers, fault injection, stress, and multi-VM nested):**
  ```sh
  ./full-test.sh            # release mode (default)
  ./full-test.sh --debug    # debug mode (excluding Miri/fuzzers/kernel-size special cases)
  ```
- **End-to-end VM integration suite (`72` tests, set `VMM_TEST_NO_NET=1` when TAP/IPv4 is
  unavailable):**
  ```sh
  VMM_TEST_NO_NET=1 cargo test --release -p vmm-tests --test boot_vms -- --test-threads=1
  ```
- **16/128-VM nested benchmarks (Pure Airlock, Pure KVM, and 50/50 Mixed):**
  ```sh
  OUTER_VCPUS=128 OUTER_RAM=128G USE_RUST_RUNNER=1 \
    ./vm_scripts/run-many-nested-vms.sh [--airlock|--kvm] --num-vms 128 --sample-secs 30
  ```
  Current AMD Zen 4 and Intel Emerald Rapids numbers live in `tests/2026-12-07-bench.md`.

---

## 4. Repository Rules & Workspace Hygiene

- **Public vs. `internal/` boundary:** Keep this root repository 100% public-safe (suitable for
  pushing directly to `github` remote `google/alioth`). Put any private patches, scripts, or
  docs strictly inside the gitignored nested repository `internal/` (`git -C internal ...`).
- **Kernel patches (`patches/linux-7.4/`):** Follow Linux kernel standards — GPL-2.0-only, zero
  new warnings, clean `./scripts/checkpatch.pl`, and **AI agents must never add `Signed-off-by`
  tags**.
- **Scratch artifacts:** Keep temporary scripts, logs, and raw benchmark JSON/serial dumps
  outside git working trees (use the agent scratch directory or `/tmp`).

---

## 5. Document Formatting Requirements

Apply these formatting rules to **every Markdown and plain-text documentation file** created or
edited in this repository (including `AGENTS.md`, design docs, reports, and benchmark summaries):

1. **Hard 100-character line limit:** No line or table row may exceed **100 characters**. Wrap
   prose paragraphs, list items, code blocks, and table cells cleanly so every line stays at or
   below 100 characters.
2. **Vertically aligned columns in tables:** Every table — both Markdown pipe tables and
   `` ```text `` blocks — must have **vertically aligned columns**, with `|` (and `+` in
   `` ```text `` borders) placed at identical column offsets across the header, separator, and
   all data rows.
3. **Word-wrap long table cells cleanly:** When a table cell would push a row past 100
   characters, wrap the cell onto continuation rows (leaving unaffected columns blank while
   preserving exact vertical `|` alignment).
4. **Verify before finishing:** Programmatically check max line length (`<= 100`) and column
   separator positions on any newly written or updated document.
