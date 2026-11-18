# `vmm-core` API v2 Proposal: Simplification, `arm64`, & Hardware IOMMU

This document reviews the current `vmm-core` Wasm/host ABI specified in
[`vmm-core.md`](vmm-core.md) (`v1`) and proposes a cleaner, more uniform
**`vmm-core` API v2** that:

1. **Simplifies and improves readability** (fewer exports, one consistent import
   namespace, unified `#[repr(C)]` types, canonical register numbering, and
   unambiguous exit-completion rules),
2. **Preserves the "same Wasm module on all platforms" invariant** (`wasm32`,
   `#![no_std] + alloc`, zero WASI, zero FP/SIMD, `SharedMemory` workers — zero
   host-OS `#[cfg]` inside `vmm-core`),
3. **Generalizes CPU, interrupt, and boot abstractions for `arm64` (`aarch64`)**,
   and
4. **Adds first-class abstractions for hardware-assisted IOMMUs** (`AMD-Vi`,
   `Intel VT-d`, `ARM SMMUv3` — covering Stage-2 page-table sharing, per-device
   `IOVA -> GPA` isolation, and 2-stage nested guest IOMMU tables).

---

## 1. Summary of v1 Limitations & v2 Improvements

| Area                   | v1 Limitation (`vmm-core.md`)      | v2 Improvement                     |
|------------------------|------------------------------------|------------------------------------|
| Bootstrap exports      | 7 exports (`vmm_init`,             | 4 exports;                         |
|                        | `vmm_num_cpus`, `vmm_stack_top`,   | `vmm_init(ver, desc_ptr)` returns  |
|                        | `vmm_bind_vcpu`, ...) and no ABI   | versioned `VmmInitDesc` with comm  |
|                        | version check.                     | & stack strides.                   |
|------------------------|------------------------------------|------------------------------------|
| GPR numbering          | `Reg` enum and                     | Single canonical hardware index    |
|                        | `VcpuCommPage::gprs` use two       | everywhere (ModRM `0..15` on       |
|                        | different `0..7` indexings.        | x86_64, `X0..X30` on arm64).       |
|------------------------|------------------------------------|------------------------------------|
| Exit completion        | `insn_len > 0` secretly shifts     | Host always completes trapped      |
|                        | `RAX` and `RIP` writeback on       | exits and advances `PC`; Wasm      |
|                        | `EXIT_IO` / `EXIT_MSR_*`;          | mutates `PC` only on decoded       |
|                        | duplicate `Shutdown`.              | `EXIT_MMIO_FAULT`.                 |
|------------------------|------------------------------------|------------------------------------|
| FFI naming & structs   | Mixed `hv_*` vs unprefixed imports | Single `"vmm"` namespace with      |
|                        | across 2 modules; duplicate `Foo`  | `<group>_<verb>` names, unified    |
|                        | + `RawFoo`; scalar `out_ptr` args. | `#[repr(C)]` structs, `i64` scalar |
|                        |                                    | returns.                           |
|------------------------|------------------------------------|------------------------------------|
| Guest RAM > 4 GiB      | `usize` (`u32` on `wasm32`) in     | All guest sizes/offsets use `u64`  |
|                        | `BoardConfig` / `MemRegion` caps   | while keeping compact 32-bit Wasm  |
|                        | Guest RAM below 4 GiB.             | pointers (`wasm32`).               |
|------------------------|------------------------------------|------------------------------------|
| CPU & IRQ portability  | x86-only `RawCpuid`, 320B x86      | `hv_arch_caps`, 512B union         |
|                        | `VcpuCommPage`, no `HVC` / `SMC`,  | `VcpuCommPage`, `EXIT_SYSREG` +    |
|                        | and BDF-less                       | `EXIT_HYPERCALL`, `source_id` on   |
|                        | `inject_msi(addr, data)`.          | MSI + GICv3/FDT.                   |
|------------------------|------------------------------------|------------------------------------|
| Hardware IOMMU         | Implicit `MemObjId` RAM/BAR        | Explicit `GpaMapFlags`,            |
|                        | guessing; single flat              | `IommuDomainId` (`STAGE2_SHARED`,  |
|                        | `IOVA == GPA` domain;              | `PAGING`, nested S1), vIOMMU in    |
|                        | `virtio-iommu` stuck in `vmm-io`.  | `vmm-core`.                        |

---

## 2. Readability & Simplification Cleanups

### 2.1 Collapse 7 Exports to 4 via `VmmInitDesc`

In `v1`, the host invokes `vmm_init() -> comm_base`, `vmm_num_cpus() -> N`, loops
`vmm_stack_top(0..=N)`, and calls `vmm_bind_vcpu(vcpu, sp)` (which only asserts
16-byte alignment and re-zeroes `comm_pages[vcpu]` already zeroed in `init_vm`),
with no ABI version or struct-stride validation.

In `v2`, `vmm_init` fills a single self-describing `VmmInitDesc`:

```rust
pub const VMM_CORE_ABI_VERSION: u32 = 2;

#[repr(C)]
pub struct VmmInitDesc {
    pub abi_version: u32,      // Must equal VMM_CORE_ABI_VERSION
    pub guest_arch: u32,       // ARCH_X86_64 = 1, ARCH_AARCH64 = 2
    pub num_cpus: u32,         // Guest vCPU count N (workers 0..N; slot N is bridge RX)
    pub comm_pages_ptr: u32,   // 64B-aligned base of [VcpuCommPage; N] in SharedMemory
    pub comm_page_stride: u32, // 512 bytes in v2
    pub stacks_base_ptr: u32,  // Base of contiguous worker stack arena [(N + 1) * stack_stride]
    pub stack_stride: u32,     // 65536B; stack_top(slot) = stacks_base_ptr + (slot + 1) * stride
    pub flags: u32,
}

// Complete export surface (`vmm-core` -> Host):
pub extern "C" fn vmm_init(abi_ver: u32, out_desc_ptr: u32) -> i32;
pub extern "C" fn vmm_on_vcpu_exit(vcpu: u32) -> i32;
pub extern "C" fn vmm_on_bridge_rx() -> i32;
pub extern "C" fn vmm_reset() -> i32;
```

### 2.2 Canonical Register Numbering & `u64` Guest Sizing

- **One GPR index per architecture**: `v1` defines `Reg::Rbx = 1, Rcx = 2` for
  `vcpu_{get,set}_regs` while `VcpuCommPage::gprs` uses hardware ModRM order
  (`RCX = 1, RDX = 2, RBX = 3`). `v2` uses canonical hardware encoding everywhere
  (`0..15` ModRM order on `x86_64`; `0..30` for `X0..X30` on `arm64`).
- **64-bit guest physical sizes on `wasm32`**: Replace remaining `usize` guest
  memory fields (`BoardConfig::mem_size`, `MemRegion::size`, `MemRange::Span`)
  with `u64` so `wasm32` `vmm-core` supports VMs with `>= 4 GiB` Guest RAM while
  keeping compact 32-bit Wasm linear-memory pointers.

### 2.3 Single Exit-Completion Rule & Clean Struct / Import Hygiene

- **No `insn_len > 0` side-channel**:
  - Lifecycle transitions (`Continue`, `Shutdown`, `Reboot`) are returned
    **exclusively** as `VmAction` from `vmm_on_vcpu_exit`, removing redundant
    `ENTRY_SHUTDOWN` / `ENTRY_REBOOT` variants from `comm.entry`.
  - On architecturally trapped exits (`EXIT_IO`, `EXIT_MMIO`, `EXIT_CPUID`,
    `EXIT_SYSREG`, `EXIT_HYPERCALL`), `vmm-core` writes the architectural
    response in `comm.entry` and the **host** applies it and advances the guest
    instruction pointer (`RIP` / `PC`).
  - `vmm-core` mutates `comm.regs` and advances `RIP` / `PC` directly **only**
    when emulating a raw instruction in `EXIT_MMIO_FAULT` (setting `dirty_regs`).
- **Unified `"vmm"` namespace & deduplicated ABI structs**:
  - Merge `"vmm"` and `"vmm_bridge"` into a single `"vmm"` import module using
    consistent `<domain>_<verb>` prefixes (`hv_*`, `vcpu_*`, `mem_*`, `gpa_*`,
    `irq_*`, `doorbell_*`, `iommu_*`, `pci_*`, `io_*`).
  - Use the `#[repr(C)]` ABI structs directly in `vmm-core` (with safe helper
    methods) instead of maintaining parallel `Foo` and `RawFoo` / `ShmFoo` types.
  - Return scalar reads (`pci_read_config -> i64`) directly in registers (`>= 0`
    zero-extended value, `< 0` `HvError`) instead of stack `out_ptr` slots.

---

## 3. Generalizing for `arm64` (`aarch64`)

A single `vmm-core` codebase can either compile one `.wasm` per guest ISA
(`vmm-core-x86_64.wasm`, `vmm-core-aarch64.wasm`) or bundle both guest boards in
a single `vmm-core.wasm` selected by `ShmBootInfo::guest_arch`. In both cases,
the `.wasm` module is **100% identical across all host operating systems**
(Linux KVM, `airlock.ko`, Motor OS Ring 0, macOS HVF, etc.) once four x86-isms
are generalized:

### 3.1 Architecture-Neutral Host Capability Discovery (`hv_arch_caps`)

`arm64` has no `CPUID`; hosts instead expose physical address range (`IPA` bits,
e.g. 40/44/48-bit Stage-2 limit), generic timer frequency (`CNTFRQ_EL0`), host GIC
version/capabilities, and `ID_AA64*` feature registers:

```rust
#[repr(C)]
pub struct HvArchHeader {
    pub guest_arch: u32,       // ARCH_X86_64 = 1, ARCH_AARCH64 = 2
    pub max_gpa_bits: u8,      // Host Stage-2 physical address width (e.g. 40, 48, 52)
    pub irqchip_model: u8,     // IRQCHIP_MSI_ONLY = 0, IRQCHIP_ARM_GICV3 = 1, ...
    pub _pad: u16,
    pub timer_freq_hz: u64,    // Architected counter Hz on arm64; TSC Hz (if fixed) on x86_64
    pub gic_dist_gpa: u64,     // Host-backed GICv3 Distributor GPA (if IRQCHIP_ARM_GICV3)
    pub gic_redist_gpa: u64,   // Host-backed GICv3 Redistributor base GPA
    pub gic_its_gpa: u64,      // Host-backed GICv3 ITS base GPA (0 if emulated/absent)
}

#[repr(C)]
pub struct HvArchFeature {
    pub id: u64,               // x86_64: (index << 32) | func; arm64: 16-bit sysreg encoding
    pub val_lo: u64,           // x86_64: (ebx << 32) | eax;    arm64: 64-bit register value
    pub val_hi: u64,           // x86_64: (edx << 32) | ecx;    arm64: 0
}
```

`vcpu_configure(vcpu, cfg_ptr)` takes a matching `VcpuConfig` header (guest
`mpidr` / `apic_id`, feature flags such as `PSCI_IN_HOST` or `PMU`, and a slice
of filtered `HvArchFeature` entries).

### 3.2 512-Byte Partitioned `VcpuCommPage` & Generalized Exits

`VcpuCommPage` is widened from `320` to `512` bytes (`8` cache lines) with an
ISA-independent 64-byte header followed by an architecture-specific register
frame:

```rust
#[repr(C, align(64))]
pub struct VcpuCommPage {
    pub exit: VmExitAbi,       // 48B: kind, flags, size, insn_len, addr, data, syndrome, insn[16]
    pub synced_regs: u32,      // SYNC_GPRS | SYNC_PC_PSTATE | SYNC_SYSREGS
    pub dirty_regs: u32,
    pub entry: VmEntryAbi,     // 24B: kind, flags, data_lo, data_hi / fault info
    pub arch: ArchCommRegs,    // Union padded to 512B total
}
```

- **`X86_64CommRegs`**: `gprs: [u64; 16]`, `rip`, `rflags`, `cr0`, `cr2`, `cr3`,
  `cr4`, `efer`, `cs: SegRegAbi`, `seg_bases: [u64; 5]`.
- **`Aarch64CommRegs`**: `x: [u64; 31]`, `sp: u64`, `pc: u64`, `pstate: u64`,
  `sctlr_el1: u64`, `tcr_el1: u64`, `ttbr0_el1: u64`, `ttbr1_el1: u64`,
  `mair_el1: u64`, `esr_el2: u64`.
- **Generalized exit kinds**:
  - `EXIT_SYSREG`: replaces `EXIT_MSR_READ` / `EXIT_MSR_WRITE`, carrying a `u32`
    architectural register ID (x86 MSR index or arm64 `Op0:Op1:CRn:CRm:Op2`
    encoding for trapped `MRS` / `MSR`).
  - `EXIT_HYPERCALL`: handles arm64 `HVC` / `SMC` (such as `PSCI` `CPU_ON`,
    `CPU_OFF`, `SYSTEM_OFF`, `SYSTEM_RESET` when not terminated in-kernel) as
    well as x86 `VMCALL` / `VMMCALL`.
  - `EXIT_MMIO_FAULT`: carries `syndrome: u64` (`ESR_EL2` on arm64, where
    `ISV == 1` supplies access width, sign-extension, and target register
    directly without instruction fetch, while `ISV == 0` falls back to 4-byte A64
    decode in `insn[..4]`).

### 3.3 Interrupt Routing (`source_id` on MSI + `irq_set_line`) & `FDT` Boot

1. **MSI Requester ID (`source_id`)**:
   On `x86_64` without interrupt remapping, `addr` (`0xfee0_...`) directly names
   the destination APIC. On **`arm64` GICv3 ITS** (and on **`x86_64` with VT-d /
   AMD-Vi Interrupt Remapping**), MSI translation is indexed by the **PCI
   requester ID (`BDF` / `StreamID`)**. Adding `source_id: u32` (`BDF` or
   `IRQ_SRC_CHIPSET = 0xffff_ffff`) to `irq_inject_msi(source_id, addr, data)`
   and to `BridgeShm`'s `ShmMsiEntry` makes MSI injection work identically across
   x86 APIC, x86 IRTE, and arm64 GICv3 ITS.
2. **Wired Interrupts (`irq_set_line`)**:
   On `arm64`, the virtual GICv3 CPU interface (`ICC_*_EL1` / `ICH_LR*_EL2`)
   lives in EL2/Ring 0 alongside the architected timer, while platform devices in
   `vmm-core` (e.g. `PL011` / `16550` MMIO UART) drive GIC SPIs via
   `irq_set_line(irq, level)`.
3. **Boot Loader (`ExecType` + Device Tree)**:
   `vmm-core` adds `ExecType::LinuxArm64` (loading the arm64 `Image` header and
   generating a Flattened Device Tree `.dtb` — or ACPI `MADT` + `GTDT` + `MCFG` +
   `IORT`/`VIOT` — in Guest RAM, keeping all boot-loader parsing inside Wasm).

---

## 4. Hardware-Assisted IOMMU (`AMD-Vi`, `Intel VT-d`, `ARM SMMUv3`)

### 4.1 Explicit Memory Attributes & Export Flags in `gpa_map`

In `v1`, `gpa_map` only passes `MemProt { READ, WRITE, EXEC, LOG_DIRTY }`, so
Ring-0 hosts inspect internal `MemObjId` provenance to guess whether a region is
cacheable Guest RAM vs. an uncached passthrough PCI BAR.

In `v2`, `gpa_map` takes explicit `GpaMapFlags`:
- Access permissions: `GPA_READ`, `GPA_WRITE`, `GPA_EXEC`, `GPA_LOG_DIRTY`.
- Memory type: `GPA_MEM_WB` (normal write-back cacheable RAM) vs.
  `GPA_MEM_DEVICE` (uncached / arm64 `Device-nGnRnE` BAR MMIO) vs. `GPA_MEM_WC`.
- `GPA_SHM_EXPORT`: publish this Guest RAM slot in `BridgeShm::ram_slots` for
  `vmm-io` and automatically include it in `IOMMU_DOM_STAGE2_SHARED` domains.

### 4.2 Explicit `IommuDomainId` (`vmm-core` Speaks Only `IOVA` & `GPA`)

`v1` couples PCI attachment (`hv_pci_attach(bdf)`) to a single implicit VM-wide
flat `IOVA == GPA` domain, while `virtio-iommu` (`IommuState`) lives in `vmm-io`
and cannot program hardware IOMMU mappings for passthrough endpoints.

`v2` moves virtual IOMMU domain management into `vmm-core` and exposes explicit
`IommuDomainId` operations in `"vmm"`. **Host physical addresses (`HPA`) never
cross into Wasm**: `vmm-core` passes `IOVA` and `GPA`, and the Ring-0 host
resolves `GPA -> pinned HPA` against its own Stage-2 table:

- **`iommu_domain_create(IOMMU_DOM_STAGE2_SHARED)`**:
  Creates an identity `IOVA == GPA` domain backed directly by the VM's Stage-2
  table. On hardware supporting Stage-2 page-table sharing (`Intel VT-d` SLPT,
  `AMD-Vi` v1 host table, `ARM SMMUv3` `S2TTB`), the CPU MMU and hardware IOMMU
  share the exact same page-table root (`HostCaps::STAGE2_IOMMU`); otherwise the
  host mirrors `GPA_SHM_EXPORT` mappings automatically. Zero runtime Wasm calls.
- **`iommu_domain_create(IOMMU_DOM_PAGING)`**:
  Creates an isolated hardware IOVA domain populated by `iommu_map(dom, iova,
  size, gpa, prot)` and `iommu_unmap(dom, iova, size)`. Enables guest OS IOMMU
  drivers (and guest userspace VFIO / DPDK) to isolate multiple passthrough PCI
  devices from one another inside the same VM, switching live via
  `pci_set_iommu_domain(dev, dom)`.
- **`iommu_bind_stage1` & `iommu_invalidate` (`HostCaps::NESTED_IOMMU`)**:
  Supports 2-stage hardware-assisted vIOMMUs (`ARM vSMMUv3`, `Intel VT-d`
  Scalable Mode, `AMD-Vi` GIOV) where the guest OS writes Stage-1 page tables
  (`IOVA -> GPA`) directly in Guest RAM while hardware walks Stage-1 + Stage-2
  (`GPA -> HPA`) without trapping `MAP` operations. Only Stage-1 context binding
  (`iommu_bind_stage1`) and IOTLB/ATC invalidation queues (`iommu_invalidate`)
  trap to `vmm-core` -> host (mapping cleanly onto Linux `IOMMUFD` nested HWPT or
  native Ring-0 SMMUv3/VT-d/AMD-Vi drivers).

| IOMMU Mode             | `vmm-core` v2 Calls                  | Host Execution (Ring 0 / KVM)    |
|------------------------|--------------------------------------|----------------------------------|
| No guest vIOMMU (or    | `iommu_domain_create`                | Shares CPU Stage-2 table (`VT-d` |
| bypass mode)           | (`STAGE2_SHARED`) -> `pci_attach`    | SLPT / `AMD-Vi` / `SMMUv3` S2)   |
|                        | `(bdf, dom)`                         | or mirrors `gpa_map`; 0 runtime  |
|                        |                                      | Wasm calls.                      |
| Paravirt               | `iommu_domain_create` (`PAGING`) ->  | Resolves `gpa -> pinned hpa`     |
| `virtio-iommu` (`MAP`  | `pci_set_iommu_domain` ->            | from Stage-2 and programs        |
| / `UNMAP`)             | `iommu_map`                          | single-stage `iova -> hpa` in    |
|                        | `(dom, iova, sz, gpa, prot)`         | hardware IOMMU.                  |
| 2-stage nested vIOMMU  | `iommu_bind_stage1` `(dom, cfg_ptr)` | Hardware walks guest Stage-1     |
| (`vSMMUv3` / `vVT-d`)  | + `iommu_invalidate`                 | (`IOVA -> GPA`) + host Stage-2   |
|                        | `(dom, req_ptr)`                     | (`GPA -> HPA`); only             |
|                        |                                      | invalidations trap.              |

---

## 5. Complete `vmm-core` v2 Import Specification

```rust
#[link(wasm_import_module = "vmm")]
unsafe extern "C" {
    // 1. Host & Architecture Capabilities
    fn hv_caps() -> u64;
    fn hv_arch_caps(hdr_out_ptr: u32, feats_out_ptr: u32, max_feats: u32) -> i32;

    // 2. vCPU Lifecycle, Cold-Path Batched Registers, & Kick
    fn vcpu_configure(vcpu: u32, cfg_ptr: u32) -> i32;
    fn vcpu_get_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_set_regs(vcpu: u32, regs_ptr: u32, regs_len: u32) -> i32;
    fn vcpu_kick(vcpu: u32) -> i32;

    // 3. Backing Memory Objects & Stage-2 GPA Mapping
    fn mem_alloc(size: u64, flags: u32) -> i32;
    fn mem_free(obj: u32) -> i32;
    fn mem_read(obj: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn mem_write(obj: u32, offset: u64, src_ptr: u32, len: u32) -> i32;
    fn gpa_map(gpa: u64, size: u64, obj: u32, offset: u64, flags: u32) -> i32;
    fn gpa_unmap(gpa: u64, size: u64) -> i32;

    // 4. Interrupts & Fast QueueNotify Doorbells
    fn irq_inject_msi(source_id: u32, addr: u64, data: u32) -> i32;
    fn irq_set_line(irq: u32, level: u32) -> i32;
    fn doorbell_register(spec_ptr: u32) -> i32;
    fn doorbell_unregister(space: u32, addr: u64, size: u32) -> i32;

    // 5. Hardware IOMMU Domains (IOVA & GPA only; never HPA)
    fn iommu_domain_create(flags: u32) -> i32;
    fn iommu_domain_free(dom: u32) -> i32;
    fn iommu_map(dom: u32, iova: u64, size: u64, gpa: u64, prot: u32) -> i32;
    fn iommu_unmap(dom: u32, iova: u64, size: u64) -> i32;
    fn iommu_bind_stage1(dom: u32, cfg_ptr: u32) -> i32;
    fn iommu_invalidate(dom: u32, req_ptr: u32) -> i32;

    // 6. PCI Endpoint Passthrough
    fn pci_attach(host_bdf: u32, iommu_dom: u32) -> i32;
    fn pci_detach(dev: u32) -> i32;
    fn pci_set_iommu_domain(dev: u32, iommu_dom: u32) -> i32;
    fn pci_reset(dev: u32) -> i32;
    fn pci_read_config(dev: u32, offset: u32, size: u32) -> i64;
    fn pci_write_config(dev: u32, offset: u32, size: u32, val: u32) -> i32;
    fn pci_bar_info(dev: u32, bar_idx: u32, out_ptr: u32) -> i32;
    fn pci_bar_read(dev: u32, bar_idx: u32, offset: u64, size: u32, out_ptr: u32) -> i32;
    fn pci_bar_write(dev: u32, bar_idx: u32, offset: u64, size: u32, val: u64) -> i32;
    fn pci_configure_msix(dev: u32, idx: u32, enabled: u32, addr: u64, data: u32) -> i32;

    // 7. Core <-> I/O Bridge
    fn io_boot_info(info_out_ptr: u32, devs_out_ptr: u32, max_devs: u32) -> i32;
    fn io_read_payload(kind: u32, offset: u64, dst_ptr: u32, len: u32) -> i32;
    fn io_configure_queues(dev: u32, queues_ptr: u32, num_queues: u32) -> i32;
    fn io_update_irq_route(dev: u32, routing_ptr: u32) -> i32;
    fn io_send_cmd(entry_ptr: u32) -> i32;
    fn io_recv_cmd(entry_out_ptr: u32) -> i32;
}
```

| `"vmm"` v2 Import         | Parameters -> Return          | Semantics                            |
|---------------------------|-------------------------------|--------------------------------------|
| `hv_caps`                 | () -> u64                     | Returns `HostCaps` (`DECODED_MMIO`,  |
|                           |                               | `DOORBELLS`, `STAGE2_IOMMU`,         |
|                           |                               | `NESTED_IOMMU`, `MSI_SOURCE_ID`).    |
| `hv_arch_caps`            | (hdr_ptr, feat_ptr, max) ->   | Fills `HvArchHeader` (ISA, IPA bits, |
|                           | i32                           | timer Hz, irqchip) + up to `max`     |
|                           |                               | `HvArchFeature` entries.             |
| `vcpu_configure`          | (vcpu, cfg_ptr) -> i32        | Creates `vcpu` with arch config      |
|                           |                               | (CPUID slice on x86_64; MPIDR +      |
|                           |                               | feature mask on arm64).              |
| `vcpu_get_regs`           | (vcpu, ptr, len) -> i32       | Batched cold-path register read in   |
|                           |                               | place over `RegEntry[len]`.          |
| `vcpu_set_regs`           | (vcpu, ptr, len) -> i32       | Batched cold-path register write     |
|                           |                               | from `RegEntry[len]` (incl.          |
|                           |                               | `MpState`).                          |
| `vcpu_kick`               | (vcpu) -> i32                 | Forces `vcpu` out of guest/halt mode |
|                           |                               | (`EXIT_INTERRUPTED`).                |
| `mem_alloc`               | (size: u64, flags) -> i32     | Allocates backing memory object;     |
|                           |                               | returns `MemObjId` (`>= 0`).         |
| `mem_free`                | (obj) -> i32                  | Frees backing memory object `obj`.   |
| `mem_read`                | (obj, off: u64, dst, len) ->  | Copies `len` bytes from `obj[off..]` |
|                           | i32                           | into Wasm memory at `dst`.           |
| `mem_write`               | (obj, off: u64, src, len) ->  | Copies `len` bytes from Wasm memory  |
|                           | i32                           | at `src` into `obj[off..]`.          |
| `gpa_map`                 | (gpa, sz, obj, off, flags) -> | Maps `obj[off..off+sz]` at Stage-2   |
|                           | i32                           | `gpa` with explicit `GpaMapFlags`    |
|                           |                               | (`MEM_WB` / `MEM_DEVICE` /           |
|                           |                               | `SHM_EXPORT`).                       |
| `gpa_unmap`               | (gpa: u64, sz: u64) -> i32    | Unmaps `[gpa..gpa+sz)` from Stage-2  |
|                           |                               | (and `BridgeShm` / shared Stage-2    |
|                           |                               | IOMMU).                              |
| `irq_inject_msi`          | (src_id, addr: u64, data) ->  | Delivers MSI `(addr, data)` from     |
|                           | i32                           | requester `src_id` (BDF / StreamID   |
|                           |                               | or `IRQ_SRC_CHIPSET`).               |
| `irq_set_line`            | (irq, level) -> i32           | Drives wired interrupt line `irq`    |
|                           |                               | (arm64 GIC SPIs or optional host     |
|                           |                               | IOAPIC).                             |
| `doorbell_register`       | (spec_ptr) -> i32             | Registers zero-Wasm `DoorbellSpec`   |
|                           |                               | notify trap.                         |
| `doorbell_unregister`     | (space, addr: u64, sz) -> i32 | Removes fast doorbell matching       |
|                           |                               | `(space, addr, sz)`.                 |
| `iommu_domain_create`     | (flags) -> i32                | Creates `IommuDomainId`              |
|                           |                               | (`STAGE2_SHARED` identity or empty   |
|                           |                               | `PAGING` domain).                    |
| `iommu_domain_free`       | (dom) -> i32                  | Destroys `IommuDomainId` `dom` (must |
|                           |                               | have no attached endpoints).         |
| `iommu_map`               | (dom, iova, sz, gpa, prot) -> | Maps `iova -> gpa` (`sz` bytes) in   |
|                           | i32                           | `PAGING` domain; host resolves       |
|                           |                               | `gpa -> hpa`.                        |
| `iommu_unmap`             | (dom, iova: u64, sz: u64) ->  | Unmaps `[iova..iova+sz)` from        |
|                           | i32                           | `PAGING` domain and flushes IOTLB.   |
| `iommu_bind_stage1`       | (dom, cfg_ptr) -> i32         | Binds guest Stage-1 root/PASID table |
|                           |                               | `GPA` to nested hardware IOMMU       |
|                           |                               | domain.                              |
| `iommu_invalidate`        | (dom, req_ptr) -> i32         | Forwards guest IOTLB / ATC           |
|                           |                               | invalidation descriptor to hardware  |
|                           |                               | IOMMU.                               |
| `pci_attach`              | (host_bdf, dom) -> i32        | Claims `host_bdf`, attaches to       |
|                           |                               | `IommuDomainId` `dom`, resets it,    |
|                           |                               | returns `PciDevId`.                  |
| `pci_detach`              | (dev) -> i32                  | Detaches `dev`, tears down           |
|                           |                               | MSI-X/BARs, and releases host        |
|                           |                               | function.                            |
| `pci_set_iommu_domain`    | (dev, dom) -> i32             | Atomically rebinds `dev` to          |
|                           |                               | `IommuDomainId` `dom` (e.g. bypass   |
|                           |                               | <-> isolated domain).                |
| `pci_reset`               | (dev) -> i32                  | Performs function-level reset on     |
|                           |                               | attached `dev`.                      |
| `pci_read_config`         | (dev, off, sz) -> i64         | Returns zero-extended `1`, `2`, or   |
|                           |                               | `4`-byte config read (`>= 0`) or     |
|                           |                               | `< 0` `HvError`.                     |
| `pci_write_config`        | (dev, off, sz, val) -> i32    | Writes `1`, `2`, or `4`-byte `val`   |
|                           |                               | to physical PCI config space.        |
| `pci_bar_info`            | (dev, bar, out_ptr) -> i32    | Writes `PciBarInfo` (`kind`, `size`, |
|                           |                               | optional `MemObjId`) to `*out_ptr`.  |
| `pci_bar_read`            | (dev, bar, off: u64, sz, out) | Trapped PIO or sub-page MMIO read    |
|                           | -> i32                        | into `*out` (`u64`).                 |
| `pci_bar_write`           | (dev, bar, off: u64, sz, val: | Trapped PIO or sub-page MMIO write   |
|                           | u64) -> i32                   | of `val`.                            |
| `pci_configure_msix`      | (dev, idx, en, addr: u64,     | Routes physical MSI-X entry `idx` to |
|                           | data) -> i32                  | guest MSI `(addr, data)` (with `dev` |
|                           |                               | StreamID) or masks.                  |
| `io_boot_info`            | (info_ptr, devs_ptr, max) ->  | Reads `ShmBootInfo` + up to `max`    |
|                           | i32                           | `ShmVirtioDeviceSpec` entries;       |
|                           |                               | returns device count.                |
| `io_read_payload`         | (kind, off: u64, dst, len) -> | Streams kernel, initramfs, or        |
|                           | i32                           | firmware/DTB payload bytes into      |
|                           |                               | `dst`.                               |
| `io_configure_queues`     | (dev, ptr, len) -> i32        | Publishes virtqueue descriptors/GPAs |
|                           |                               | (or IOVA domain ID) into             |
|                           |                               | `BridgeShm`.                         |
| `io_update_irq_route`     | (dev, ptr) -> i32             | Publishes `ShmDeviceMsixRouting`     |
|                           |                               | (including `source_id`) into         |
|                           |                               | `BridgeShm`.                         |
| `io_send_cmd`             | (entry_ptr) -> i32            | Pushes `CoreToIoEntry` to            |
|                           |                               | `BridgeShm::c2i_entries` and wakes   |
|                           |                               | I/O host.                            |
| `io_recv_cmd`             | (out_ptr) -> i32              | Pops next control `IoToCoreEntry`    |
|                           |                               | into `*out_ptr` (`1`, `0`, or        |
|                           |                               | `< 0`).                              |
