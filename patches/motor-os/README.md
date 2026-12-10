# Motor OS Patches

No code patches are currently required against upstream `moturus/motor-os`
(`a855bb99599dd8f10401efbb4e2a72a5d95c904b`).

Motor OS is consumed read-only for:

- Kernel/userspace Cargo crates (`src/sys/lib/moto-rt`, `frusa`, `moto-sdk`, `src/third_party/*`,
  and `external-sources/wasmtime`).
- Prebuilt release VM images (`vm_images/release/{kloader,initrd,motor-os.qcow2,test.key}`) and
  `tools/imager` used by Motor OS integration tests.
