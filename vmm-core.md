# `vmm-core` Wasm / Host Interface (`vmm-core` API)

This document specifies the binary and Rust ABI boundary between the sandboxed
`vmm-core` WebAssembly guest module (`vmm-core/src/wasm.rs`,
`vmm-core/src/host.rs`) and its native hypervisor host (`vmm-core-host` on Linux
KVM, `tests/kernel/src/vmm/` in Motor OS Ring 0, and `vmm-core-kmod` in Linux
Ring-0 `airlock.ko`).

---

## 1. Module & Execution Contract

`vmm-core` is compiled once for `wasm32-unknown-unknown` (`#![no_std] + alloc`)
into a single platform-independent `vmm-core.wasm` binary (and precompiled into
`.cwasm` images) with the following invariants:

1. **Zero WASI, Zero Floating-Point / SIMD**:
   `vmm-core` imports only `("env", "memory")`, `"vmm"`, and `"vmm_bridge"`.
   Both the `.wasm` bytecode and compiled `.cwasm` machine code are verified at
   build and load time to contain zero floating-point or vector instructions, so
   Ring-0 hosts can call `vmm-core` on hot VM exits without saving FPU state.
2. **Host-Driven, Non-Blocking Execution**:
   `vmm-core` never spawns threads, sleeps, or blocks inside Wasm. Every export
   performs a bounded state transition and returns immediately to the host.
3. **Imported `SharedMemory` & Multi-Instance Workers**:
   The module is linked with `--import-memory --shared-memory` and passive data
   segments. The host creates a single `wasmtime::SharedMemory` imported as
   `("env", "memory")` and instantiates `1 + (num_cpus + 1)` lightweight
   `(Store, Instance)` pairs sharing that linear memory:
   - **Bootstrap instance**: runs `vmm_init()`, `vmm_num_cpus()`,
     `vmm_stack_top(slot)`, and `vmm_reset()`.
   - **`num_cpus` vCPU worker instances (`slot = 0..num_cpus`)**: each bound to
     its own 64 KiB 16-byte-aligned shadow stack (`__stack_pointer` global) and
     invoked exclusively by that vCPU's host thread via `vmm_on_vcpu_exit(vcpu)`.
   - **Bridge-RX worker instance (`slot = num_cpus`)**: bound to its own 64 KiB
     shadow stack and invoked by the host control-plane listener via
     `vmm_on_bridge_rx()`.
4. **Pointer & Return-Code Conventions**:
   - All pointers passed across Wasm FFI are 32-bit byte offsets (`u32`) into
     `("env", "memory")`, bounds-checked by the host before dereferencing.
   - Fallible functions return `i32`: values `>= 0` carry success (`0` for unit,
     counts, byte offsets, `MemObjId`, `PciDevId`, or `VmAction`), while values
     `< 0` encode `HvError`:
     - `-1`: `InvalidParam`
     - `-2`: `NoMemory`
     - `-3`: `WouldBlock`
     - `-4`: `Interrupted`
     - `-5`: `Unsupported`
     - `-6` (or any other `< 0`): `HardwareFault`

---

## 2. Host Lifecycle Protocol

```text
Host                                              vmm-core (SharedMemory)
----                                              -----------------------
1. Create SharedMemory ("env", "memory")
   Link "vmm" (21 funcs) + "vmm_bridge" (6 funcs)
2. Instantiate bootstrap instance --------------> (passive segments; .data init once)
3. Call vmm_init() -----------------------------> bridge_boot_info()
                                                  hv_caps(), hv_supported_cpuids()
                                                  vcpu_configure(0..N), mem_alloc(), gpa_map()
                                                  bridge_read_payload() -> load kernel/ACPI
                                                  vcpu_set_regs(0..N) (BSP Runnable, APs Uninit)
                  <-- returns comm_base (i32) --- allocates [VcpuCommPage; N] + (N+1) stacks
4. Call vmm_num_cpus() -> N
5. For slot in 0..=N:
     sp = vmm_stack_top(slot)
     Instantiate worker[slot], set global "__stack_pointer" = sp
     If slot < N: call vmm_bind_vcpu(slot, sp)
6. Run steady-state loops concurrently:
   - vCPU[i] thread:
       loop {
         host.enter_guest(i, &mut comm[i]);       // fast doorbells handled in host (0 Wasm)
         act = worker[i].vmm_on_vcpu_exit(i);     // slow-path exit via comm[i] in place
         if act != Continue { break; }
       }
   - Bridge-RX thread:
       while host.wait_bridge_rx() {              // VirtioIrq MSI injected in host (0 Wasm)
         worker[N].vmm_on_bridge_rx();            // drains SerialRx & RequestShutdown
       }
7. On VmAction::Reboot (2):
   Join/park vCPU threads -> bootstrap.vmm_reset() -> re-bind worker[0..N] -> resume step 6.
```

---

## 3. Exports (`vmm-core` -> Host)

```rust
// Exported Wasm linear-memory stack pointer (LLVM global[0]):
//   (global (export "__stack_pointer") (mut i32))

pub extern "C" fn vmm_init() -> i32;
pub extern "C" fn vmm_num_cpus() -> u32;
pub extern "C" fn vmm_stack_top(slot_id: u32) -> u32;
pub extern "C" fn vmm_bind_vcpu(vcpu_id: u32, stack_top: u32);
pub extern "C" fn vmm_on_vcpu_exit(vcpu_id: u32) -> i32;
pub extern "C" fn vmm_on_bridge_rx() -> i32;
pub extern "C" fn vmm_reset() -> i32;
```

| Export Symbol        | Signature               | Behavior & Return Value                         |
|----------------------|-------------------------|-------------------------------------------------|
| `vmm_init`           | () -> i32               | Builds `Machine`, allocates & maps Guest RAM,   |
|                      |                         | loads kernel & ACPI, initializes vCPUs; returns |
|                      |                         | `VcpuCommPage` base offset or `< 0` `HvError`.  |
| `vmm_num_cpus`       | () -> u32               | Returns configured guest vCPU count (`0` before |
|                      |                         | `vmm_init`).                                    |
| `vmm_stack_top`      | (slot: u32) -> u32      | Returns 16B-aligned disjoint stack top for      |
|                      |                         | worker `slot` (`0..N` vCPUs, `N` bridge RX), or |
|                      |                         | `0`.                                            |
| `vmm_bind_vcpu`      | (vcpu: u32, sp: u32)    | Validates `vcpu` and `sp` alignment and zeroes  |
|                      |                         | `comm_pages[vcpu]`; traps if invalid.           |
| `vmm_on_vcpu_exit`   | (vcpu: u32) -> i32      | Handles slow-path exit in `comm_pages[vcpu]`;   |
|                      |                         | returns `VmAction` (`0..=2`) or `< 0`           |
|                      |                         | `HvError`.                                      |
| `vmm_on_bridge_rx`   | () -> i32               | Drains pending `IoToCoreEntry` messages         |
|                      |                         | (`SerialRx`, `RequestShutdown`); returns        |
|                      |                         | `VmAction` or `< 0`.                            |
| `vmm_reset`          | () -> i32               | Resets devices, unmaps RAM/BARs, and re-runs    |
|                      |                         | `init_vm` for reboot; returns `0` or `< 0`.     |
| `__stack_pointer`    | global mut i32          | LLVM linear-memory shadow stack pointer; set    |
|                      |                         | per worker instance before invoking exports.    |

(`vmm-core` also exports internal float-free `__vmm_memcpy` and `__vmm_memset`
symbols used by `no_std` memory intrinsics; hosts do not call them.)

`VmAction` codes returned by `vmm_on_vcpu_exit` and `vmm_on_bridge_rx`:
- `0` (`VmAction::Continue`): re-enter guest execution on this vCPU.
- `1` (`VmAction::Shutdown`): guest or I/O plane requested poweroff; `vmm-core`
  automatically kicks all peer vCPUs and sends `CORE_MSG_SHUTDOWN` to `vmm-io`.
- `2` (`VmAction::Reboot`): guest requested reset; `vmm-core` kicks peer vCPUs
  so the host can synchronize threads and invoke `vmm_reset()`.

---

## 4. Per-vCPU Shared State (`VcpuCommPage`)

`vmm_init()` allocates a contiguous `[VcpuCommPage; num_cpus]` array in
`SharedMemory` and returns its byte offset (`64`-byte aligned, `320` bytes per
vCPU). Each vCPU's `VcpuCommPage` is owned exclusively by that vCPU's host
runner while in guest mode and by `vmm_on_vcpu_exit(vcpu_id)` during an exit,
eliminating per-exit register FFI calls:

```rust
#[repr(C, align(64))]
pub struct VcpuCommPage {
    pub exit: RawVmExit,       // 40B: filled by host before vmm_on_vcpu_exit()
    pub synced_regs: u32,      // Bitmask of valid register groups populated by host
    pub dirty_regs: u32,       // Bitmask of register groups modified by vmm-core
    pub gprs: [u64; 16],       // x86_64 ModRM order: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, ..R15
    pub rip: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub cs: RawSegReg,         // 24B: base, limit, access, selector (16/32/64-bit decode mode)
    pub entry: RawVmEntry,     // 24B: completion filled by vmm-core for next guest entry
    pub ds_base: u64,
    pub es_base: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ss_base: u64,
}
```

### 4.1 Register Sync Bitmasks (`synced_regs` / `dirty_regs`)

- `SYNC_REG_GPRS` (`1 << 0`): `gprs[0..16]`.
- `SYNC_REG_RIP_RFLAGS` (`1 << 1`): `rip` and `rflags`.
- `SYNC_REG_SREGS` (`1 << 2`): `cr0`, `cr2`, `cr3`, `cr4`, `efer`, `cs`, and
  `ds_base..ss_base`.

### 4.2 `RawVmExit` (`host -> vmm-core`, 40 bytes) & `RawVmEntry` (`vmm-core -> host`, 24 bytes)

```rust
#[repr(C)]
pub struct RawVmExit {
    pub addr_or_port: u64,     // GPA, 16-bit I/O port, MSR index, or (index << 32) | func
    pub data_or_gva: u64,      // Write value (Io/Mmio/MsrWrite) or faulting GVA (MmioFault)
    pub kind: u32,             // EXIT_* discriminant (0..=8)
    pub flags: u8,             // EXIT_FLAG_IS_WRITE (1<<0), EXIT_FLAG_HAS_GVA (1<<1)
    pub size: u8,              // Access width in bytes (1, 2, 4, 8) for EXIT_IO / EXIT_MMIO
    pub insn_len: u8,          // Fetched instruction byte count (0..=15)
    pub insn_bytes: [u8; 15],  // Raw instruction bytes for EXIT_MMIO_FAULT
    pub _pad: [u8; 2],
}

#[repr(C)]
pub struct RawVmEntry {
    pub data: u64,             // Read completion data for ENTRY_IO / ENTRY_MMIO / ENTRY_MSR
    pub kind: u32,             // ENTRY_* discriminant (0..=6)
    pub error_code: u32,       // Architectural exception error code (if has_error_code != 0)
    pub vector: u8,            // Exception vector for ENTRY_INJECT_FAULT (e.g. #GP = 13, #PF = 14)
    pub has_error_code: u8,
    pub msr_error: u8,         // Non-zero if MSR access failed
    pub _pad: [u8; 5],
}
```

| `RawVmExit.kind`         | Fields Used                      | Response in `VcpuCommPage`         |
|--------------------------|----------------------------------|------------------------------------|
| `EXIT_IO` (`0`)          | `addr_or_port`, `size`,          | `ENTRY_IO` (or `Shutdown` /        |
|                          | `IS_WRITE`, `data_or_gva`; opt.  | `Reboot`); if `insn_len > 0`,      |
|                          | `insn_len`                       | updates `RAX` & `rip`.             |
| `EXIT_MMIO` (`1`)        | `addr_or_port` (`gpa`), `size`,  | Pre-decoded MMIO (`DECODED_MMIO`); |
|                          | `IS_WRITE`, `data_or_gva`        | sets `ENTRY_MMIO`.                 |
| `EXIT_SHUTDOWN` (`2`)    | None                             | Sets `ENTRY_SHUTDOWN`, returns     |
|                          |                                  | `VmAction::Shutdown`.              |
| `EXIT_REBOOT` (`3`)      | None                             | Sets `ENTRY_REBOOT`, returns       |
|                          |                                  | `VmAction::Reboot`.                |
| `EXIT_INTERRUPTED` (`4`) | None (host signal / wakeup IPI)  | Returns `Shutdown` or `Reboot` if  |
|                          |                                  | VM state changed, else `Continue`. |
| `EXIT_MMIO_FAULT` (`5`)  | `gpa`, optional GVA, `IS_WRITE`, | Decodes `insn_bytes` in Wasm,      |
|                          | `insn_len`, `insn_bytes`, regs   | updates `gprs` + `rip` or          |
|                          |                                  | `ENTRY_INJECT_FAULT`.              |
| `EXIT_CPUID` (`6`)       | `func` (`[31:0]`), `index`       | Writes `RAX..RDX`, advances `rip`, |
|                          | (`[63:32]`), opt. `insn_len`     | sets `ENTRY_NONE`.                 |
| `EXIT_MSR_READ` (`7`)    | `addr_or_port` (`msr`), optional | Sets `ENTRY_MSR`; if               |
|                          | `insn_len > 0`                   | `insn_len > 0`, writes `EAX:EDX`   |
|                          |                                  | and advances `rip`.                |
| `EXIT_MSR_WRITE` (`8`)   | `msr`, `data_or_gva`, optional   | Sets `ENTRY_MSR`; updates          |
|                          | `insn_len > 0`                   | `comm.efer` if `IA32_EFER`;        |
|                          |                                  | advances `rip` if `len > 0`.       |

Notice the dual convention on `EXIT_IO`, `EXIT_MSR_READ`, and `EXIT_MSR_WRITE`:
- Hosts like Linux KVM leave `insn_len = 0` because KVM's kernel exit structure
  consumes `ENTRY_IO` / `ENTRY_MSR` directly and advances `RIP` in the kernel.
- Ring-0 hosts (Motor OS and `airlock.ko`) pass `insn_len > 0` with synced GPRs
  and `rip`, letting `vmm-core` update `RAX`/`RDX` and advance `rip` directly in
  `VcpuCommPage`.

---

## 5. `"vmm"` Host Imports (`VmmHostCore`)

The `"vmm"` import module exposes 24 pure hardware-virtualization functions
(backed in Rust by `VmmHostCore`). It contains no VirtIO, UART, or boot-loader
concepts.

```rust
#[link(wasm_import_module = "vmm")]
unsafe extern "C" {
    // 1. Capabilities & CPUID
    fn hv_caps() -> u32;
    fn hv_supported_cpuids(dst_ptr: u32, max_entries: u32) -> i32;

    // 2. Cold-path vCPU setup, batched registers, & cross-vCPU kick
    fn vcpu_configure(vcpu: u32, cpuids_ptr: u32, cpuids_len: u32) -> i32;
    fn vcpu_get_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_set_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_kick(vcpu: u32) -> i32;

    // 3. Backing memory objects & Stage-2 GPA mapping
    fn mem_alloc(size: u64) -> i32;
    fn mem_free(obj: u32) -> i32;
    fn mem_read(obj: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn mem_write(obj: u32, offset: u64, src_ptr: u32, len: u32) -> i32;
    fn gpa_map(gpa: u64, size: u64, obj: u32, offset: u64, prot: u32) -> i32;
    fn gpa_unmap(gpa: u64, size: u64) -> i32;

    // 4. Interrupt injection & fast QueueNotify doorbells
    fn inject_msi(addr: u64, data: u32) -> i32;
    fn set_gsi_level(gsi: u32, active: u32) -> i32;
    fn register_doorbell(spec_ptr: u32) -> i32;
    fn unregister_doorbell(space: u32, addr: u64, size: u32) -> i32;

    // 5. PCI endpoint passthrough (optional; return HvError::Unsupported if absent)
    fn hv_pci_attach(host_bdf: u32) -> i32;
    fn hv_pci_detach(dev: u32) -> i32;
    fn hv_pci_reset(dev: u32) -> i32;
    fn hv_pci_read_config(dev: u32, offset: u32, size: u32, out_ptr: u32) -> i32;
    fn hv_pci_write_config(dev: u32, offset: u32, size: u32, val: u32) -> i32;
    fn hv_pci_bar_info(dev: u32, bar_idx: u32, out_ptr: u32) -> i32;
    fn hv_pci_bar_io(
        dev: u32, bar_idx: u32, offset: u64, size: u32,
        is_write: u32, val: u64, out_ptr: u32,
    ) -> i32;
    fn hv_pci_configure_msix(dev: u32, entry_idx: u32, enabled: u32, addr: u64, data: u32) -> i32;
}
```

| `"vmm"` Import           | Parameters -> Return       | Host Semantics                           |
|--------------------------|----------------------------|------------------------------------------|
| `hv_caps`                | () -> u32                  | Returns `HostCaps` bitmask               |
|                          |                            | (`DECODED_MMIO`, `HW_IOAPIC`,            |
|                          |                            | `DOORBELLS`).                            |
| `hv_supported_cpuids`    | (dst_ptr, max) -> i32      | Writes up to `max` `RawCpuid` entries to |
|                          |                            | `dst_ptr`; returns count or `< 0`.       |
| `vcpu_configure`         | (vcpu, ptr, len) -> i32    | Creates/initializes `vcpu` and installs  |
|                          |                            | guest CPUID table (`RawCpuid[len]`).     |
| `vcpu_get_regs`          | (vcpu, ptr, len) -> i32    | Batched cold-path register read in place |
|                          |                            | over `RawRegEntry[len]`.                 |
| `vcpu_set_regs`          | (vcpu, ptr, len) -> i32    | Batched cold-path register write from    |
|                          |                            | `RawRegEntry[len]` (incl. `MpState`).    |
| `vcpu_kick`              | (vcpu) -> i32              | Forces `vcpu` out of guest/halt mode     |
|                          |                            | (`VmExit::Interrupted`) on shutdown or   |
|                          |                            | reboot.                                  |
| `mem_alloc`              | (size: u64) -> i32         | Allocates page-aligned backing memory    |
|                          |                            | object; returns `MemObjId` (`>= 0`).     |
| `mem_free`               | (obj) -> i32               | Releases backing memory object `obj`.    |
| `mem_read`               | (obj, off, dst, len) ->    | Copies `len` bytes from `obj[off..]`     |
|                          | i32                        | into Wasm linear memory at `dst`.        |
| `mem_write`              | (obj, off, src, len) ->    | Copies `len` bytes from Wasm linear      |
|                          | i32                        | memory at `src` into `obj[off..]`.       |
| `gpa_map`                | (gpa, sz, obj, off, prot)  | Maps `obj[off..off+sz]` at Stage-2 `gpa` |
|                          | -> i32                     | with `MemProt` (plus IOMMU/shm slots for |
|                          |                            | RAM).                                    |
| `gpa_unmap`              | (gpa, sz) -> i32           | Unmaps `[gpa..gpa+sz)` from Stage-2 page |
|                          |                            | tables (and IOMMU/shm slots).            |
| `inject_msi`             | (addr: u64, data) -> i32   | Delivers architectural MSI               |
|                          |                            | `(addr, data)` to target guest vCPU(s).  |
| `set_gsi_level`          | (gsi, active) -> i32       | Drives pin `gsi` when                    |
|                          |                            | `HostCaps::HW_IOAPIC` is set (unused     |
|                          |                            | with in-Wasm `IoApic`).                  |
| `register_doorbell`      | (spec_ptr) -> i32          | Registers fast-path `RawDoorbellSpec`    |
|                          |                            | notify trap (`0` Wasm calls on hit).     |
| `unregister_doorbell`    | (space, addr, sz) -> i32   | Removes fast-path doorbell matching      |
|                          |                            | `(space, addr, sz)`.                     |
| `hv_pci_attach`          | (host_bdf) -> i32          | Binds `host_bdf` to VM IOMMU domain,     |
|                          |                            | resets it, and returns `PciDevId`.       |
| `hv_pci_detach`          | (dev) -> i32               | Detaches `dev` from VM, tears down       |
|                          |                            | MSI-X/BARs, and releases device.         |
| `hv_pci_reset`           | (dev) -> i32               | Performs function-level reset on         |
|                          |                            | attached `dev`.                          |
| `hv_pci_read_config`     | (dev, off, sz, out) -> i32 | Reads `1`, `2`, or `4`-byte physical PCI |
|                          |                            | config register into `*out` (`u32`).     |
| `hv_pci_write_config`    | (dev, off, sz, val) -> i32 | Writes `1`, `2`, or `4`-byte `val` to    |
|                          |                            | physical PCI config register `off`.      |
| `hv_pci_bar_info`        | (dev, bar, out) -> i32     | Writes `RawPciBarInfo` (`kind`, `size`,  |
|                          |                            | optional `MemObjId`) to `*out`.          |
| `hv_pci_bar_io`          | (dev, bar, off, sz, wr,    | Performs trapped PIO/sub-page MMIO read  |
|                          | val, out) -> i32           | (`wr=0 -> *out`) or write (`wr=1`).      |
| `hv_pci_configure_msix`  | (dev, idx, en, addr, data) | Routes physical MSI-X vector `idx` to    |
|                          | -> i32                     | guest MSI `(addr, data)` or masks        |
|                          |                            | (`en=0`).                                |

### `"vmm"` FFI Structs (`#[repr(C)]`)

```rust
#[repr(C)] // 28 bytes
pub struct RawCpuid {
    pub func: u32, pub has_index: u32, pub index: u32,
    pub eax: u32, pub ebx: u32, pub ecx: u32, pub edx: u32,
}

#[repr(C)] // 32 bytes (REG_CLASS_{GPR=0, SREG=1, SEG=2, DT=3, MSR=4, MP_STATE=5})
pub struct RawRegEntry {
    pub reg_class: u32, pub reg_index: u32, pub scalar_or_base: u64,
    pub limit: u32, pub access: u32, pub selector: u16, pub _pad: [u8; 6],
}

#[repr(C)] // 32 bytes
pub struct RawDoorbellSpec {
    pub addr: u64, pub datamatch: u64, pub space: u32, pub has_datamatch: u32,
    pub dev_id: u32, pub queue_idx: u16, pub size: u8, pub _pad: u8,
}

#[repr(C)] // 16 bytes
pub struct RawPciBarInfo {
    pub size: u64, pub mem_obj: u32,
    pub has_mem_obj: u8, pub kind: u8, pub prefetchable: u8, pub _pad: u8,
}
```
  When a physical MMIO BAR is 4 KiB-aligned, the host wraps its physical pages
  in a synthetic `MemObjId` (`has_mem_obj = 1`) so `PassthroughPciDev` in
  `vmm-core` can map 4 KiB pages disjoint from the MSI-X table/PBA directly into
  Stage-2 via the existing `gpa_map` import.

---

## 6. `"vmm_bridge"` Host Imports (`VmmCoreBridge` & `BridgeShm`)

The `"vmm_bridge"` import module exposes 6 functions connecting `vmm-core` to
the userspace `vmm-io` plane over `BridgeShm`:

```rust
#[link(wasm_import_module = "vmm_bridge")]
unsafe extern "C" {
    fn bridge_boot_info(boot_info_out_ptr: u32, devs_out_ptr: u32, max_devs: u32) -> i32;
    fn bridge_read_payload(kind: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn bridge_configure_queues(dev: u32, queues_ptr: u32, num_queues: u32) -> i32;
    fn bridge_update_irq_route(dev: u32, routing_ptr: u32) -> i32;
    fn bridge_send_cmd(entry_ptr: u32) -> i32;
    fn bridge_recv_cmd(entry_out_ptr: u32) -> i32;
}
```

| `"vmm_bridge"` Import       | Parameters -> Return       | Bridge Semantics                      |
|-----------------------------|----------------------------|---------------------------------------|
| `bridge_boot_info`          | (info, devs, max) -> i32   | Reads `ShmBootInfo` and up to `max`   |
|                             |                            | `ShmVirtioDeviceSpec` entries;        |
|                             |                            | returns device count.                 |
| `bridge_read_payload`       | (kind, off, dst, len) ->   | Reads kernel (`0`) or initramfs (`1`) |
|                             | i32                        | payload bytes into `dst`; returns     |
|                             |                            | bytes read.                           |
| `bridge_configure_queues`   | (dev, ptr, len) -> i32     | Publishes `ShmVirtioQueueConfig[len]` |
|                             |                            | into `BridgeShm::device_queues[dev]`. |
| `bridge_update_irq_route`   | (dev, ptr) -> i32          | Publishes resolved                    |
|                             |                            | `ShmDeviceMsixRouting` into           |
|                             |                            | `BridgeShm::msix_routing[dev]`.       |
| `bridge_send_cmd`           | (entry_ptr) -> i32         | Enqueues `CoreToIoEntry` into         |
|                             |                            | `BridgeShm::c2i_entries` and wakes    |
|                             |                            | I/O host if needed.                   |
| `bridge_recv_cmd`           | (out_ptr) -> i32           | Pops next control `IoToCoreEntry`     |
|                             |                            | into `*out_ptr`; returns `1`, `0`     |
|                             |                            | (empty), or `< 0`.                    |

### How `"vmm"` and `"vmm_bridge"` Cooperate on Fast Paths

1. **Zero-Copy Guest RAM (`gpa_map` -> `BridgeShm::ram_slots`)**:
   When `vmm-core` allocates Guest RAM via `mem_alloc` and maps it via
   `gpa_map`, the core host allocates out of the shared Guest RAM arena and
   publishes `(gpa, size, shm_offset)` into `BridgeShm::ram_slots` (and into any
   attached host IOMMU domain). `vmm-io` can then DMA directly into Guest RAM
   without involving `vmm-core`. Device BAR `MemObjId`s returned by
   `hv_pci_bar_info` are marked non-RAM by the host, so `gpa_map` maps them
   uncached in Stage-2 without exposing them in `ram_slots` or IOMMU DMA tables.
2. **Zero-Wasm `QueueNotify` (`register_doorbell` -> `BridgeShm::c2i_entries`)**:
   Guest writes to a registered doorbell GPA/port bypass `vmm_on_vcpu_exit`
   entirely; the host pushes `CORE_MSG_VIRTIO_NOTIFY` (coalescing duplicates)
   into `BridgeShm::c2i_entries` and wakes `vmm-io`.
3. **Zero-Wasm `VirtioIrq` (`bridge_update_irq_route` -> `inject_msi`)**:
   `BridgeShm::i2c_entries` carries `IO_MSG_VIRTIO_IRQ`, `IO_MSG_SERIAL_RX`, and
   `IO_MSG_REQUEST_SHUTDOWN`. The core host intercepts `IO_MSG_VIRTIO_IRQ`
   before Wasm, looks up `(addr, data)` in `BridgeShm::msix_routing[dev]`, and
   delivers the MSI directly; `vmm_on_bridge_rx()` is woken only for slow-path
   control messages (`SerialRx` and `RequestShutdown`).
