# Airlock Syzkaller Integration (`dev/airlock`)

This directory provides ready-to-wire syzkaller descriptions, C pseudo-syscalls, and a manager
config template covering the three Ring-0 Airlock fuzzing targets defined in
`tests/validation.md`:

| Target | Entry Points                                     | Coverage Scope                   |
| ------ | ------------------------------------------------ | -------------------------------- |
| A      | `openat$airlock`, `ioctl$AIRLOCK_*`              | IOCTL & fd/VMA lifecycle         |
| B      | `syz_airlock_open_cwasm`, `syz_airlock_setup_vm` | SHM concurrency & OOM unwind     |
| C      | `syz_airlock_run_guest`                          | L2 SVM/VMX exits via remote KCOV |

## 1. Build the KCOV + KASAN + Fault-Injection L1 Kernel

Use `vm_scripts/run-qemu-airlock-stress.sh` or build directly against `../linux-stable`:

```bash
./vm_scripts/run-qemu-airlock-stress.sh --sanitizer-profile syzkaller --duration 5
```

This merges `vmm-core-kmod/l1-guest.config`, `vmm-core-kmod/l1-stress-debug.config`, and
`vmm-core-kmod/l1-syzkaller.config` into `target/linux-kbuild-syz/` and compiles `airlock.ko` in
`target/vmm-core-kmod-syz/` with full C + Rust KCOV (`CONFIG_KCOV_ENABLE_COMPARISONS=y`) and remote
kthread KCOV (`kcov_remote_start_common` / `kcov_remote_stop`).

Optional: enable `CONFIG_DEBUG_INFO_DWARF4=y` in `target/linux-kbuild-syz/.config` (then re-run
`olddefconfig`) when generating source-line HTML coverage reports in `syz-manager`.

## 2. Wire into Syzkaller

1. Copy `vmm-core-kmod/c/airlock_uapi.h` into syzkaller's `sys/linux/` include search path (or
   symlink it to `linux/airlock_uapi.h`).
2. Copy `vmm-core-kmod/syzkaller/dev_airlock.txt` to `<syzkaller>/sys/linux/dev_airlock.txt`.
3. Copy `vmm-core-kmod/syzkaller/common_airlock.h` to `<syzkaller>/executor/common_airlock.h` and
   include `"common_airlock.h"` from `<syzkaller>/executor/common_linux.h` (guard `executor/`
   dispatch hooks for `syz_airlock_open_cwasm`, `syz_airlock_setup_vm`, `syz_airlock_run_guest`).
4. Regenerate descriptions and rebuild syzkaller (`make generate && make`).
5. Copy `vmm-core-kmod/syzkaller/syz-manager.cfg.template`, replace `/path/to/...` placeholders,
   ensure the rootfs image stages `/opt/airlock/vmm-core-motor.cwasm` and loads
   `target/vmm-core-kmod-syz/airlock.ko` before `syz-executor` starts, and run:

```bash
./bin/syz-manager -config /path/to/syz-airlock.cfg
```
