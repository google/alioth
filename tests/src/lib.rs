// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! End-to-end integration test harness for `wasm-vmm` (`alioth-vmm`).
//!
//! External VM guest artifacts live outside the `alioth-vmm` git repository and are
//! referenced relative to the workspace root (`..`):
//! - `.deps/guest-images/`: `bzImage`, `initramfs.cpio.gz`, and `alpine.raw`.
//! - `.deps/motor-os/`: Motor OS checkout materialized via `cargo xtask deps sync --profile motor`
//!   workspace, whose release build populates `vm_images/release/{kloader,initrd,motor-os.qcow2}`.
//!   See <https://github.com/moturus/motor-os/blob/main/docs/build.md> for how this
//!   directory layout and its VM artifacts are built.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub mod bench_compare;
pub mod many_native;
pub mod many_nested;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmMode {
    Cwasm,
    Wasm,
}

impl VmmMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cwasm => "cwasm",
            Self::Wasm => "wasm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L0Engine {
    Wasm(VmmMode),
    Chv,
}

impl L0Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wasm(VmmMode::Cwasm) => "wasm-cwasm",
            Self::Wasm(VmmMode::Wasm) => "wasm-wasm",
            Self::Chv => "chv",
        }
    }
}

pub fn find_chv_binary() -> PathBuf {
    if let Some(env_p) = std::env::var_os("CHV_BIN") {
        let p = PathBuf::from(env_p);
        assert!(
            p.is_file(),
            "CHV_BIN='{}' does not point to an existing binary",
            p.display()
        );
        return p;
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("cloud-hypervisor-static");
            if cand.is_file() {
                return cand;
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let cand = PathBuf::from(home).join("bin/cloud-hypervisor-static");
        if cand.is_file() {
            return cand;
        }
    }
    panic!("cloud-hypervisor-static not found in PATH or ~/bin (set CHV_BIN)");
}

pub fn vmm_prebuilt() -> bool {
    matches!(
        std::env::var("VMM_PREBUILT").ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn require_prebuilt_file(path: &Path, label: &str) {
    assert!(
        path.is_file(),
        "VMM_PREBUILT=1: missing prebuilt {label} '{}'",
        path.display()
    );
}

pub fn repo_root() -> PathBuf {
    if let Some(root) = std::env::var_os("VMM_WORKSPACE_ROOT") {
        let p = PathBuf::from(root);
        assert!(
            p.is_dir(),
            "VMM_WORKSPACE_ROOT='{}' does not point to an existing directory",
            p.display()
        );
        return p;
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests crate must live directly under workspace root")
        .to_path_buf()
}

pub fn linux_blobs_dir() -> PathBuf {
    let raw = std::env::var_os("LINUX_BLOBS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join(".deps/guest-images"));
    fs::canonicalize(&raw).unwrap_or_else(|e| {
        panic!(
            "Linux blobs directory '{}' not found (override with LINUX_BLOBS_DIR): {e}",
            raw.display()
        )
    })
}

/// Resolves the Motor OS release artifacts directory (`.deps/motor-os/vm_images/release`).
///
/// Motor OS is materialized into `.deps/motor-os` via `cargo xtask deps sync --profile motor`
/// repository; see <https://github.com/moturus/motor-os/blob/main/docs/build.md>.
pub fn motor_os_release_dir() -> PathBuf {
    let raw = if let Some(dir) = std::env::var_os("MOTO_DIR") {
        PathBuf::from(dir)
    } else {
        let moto_root = std::env::var_os("MOTO_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root().join(".deps/motor-os"));
        moto_root.join("vm_images/release")
    };
    fs::canonicalize(&raw).unwrap_or_else(|e| {
        panic!(
            "Motor OS release directory '{}' not found (see https://github.com/moturus/motor-os/blob/main/docs/build.md): {e}",
            raw.display()
        )
    })
}

/// Magic constant at offset 0 of Motor OS's 512-byte `InitrdHeader`.
pub const INITRD_HEADER_MAGIC: u32 = 0xf402_100f;

/// 4 KiB page-aligned start offset of the `sys-io` (`test-init`) ELF inside `initrd-test-guest`.
///
/// Satisfies `kernel/src/init.rs`: `initrd.len() > 4096` and 4 KiB alignment for zero-copy
/// `place_sys_io` (`vmem_map_reserved_pages`).
pub const INITRD_SYS_IO_START: u32 = 4096;

/// Packs a stripped Motor OS PID 2 (`test-init`) ELF into a standalone `initrd-test-guest` image.
pub fn pack_test_guest_initrd(test_init_elf: &[u8]) -> Vec<u8> {
    assert!(
        !test_init_elf.is_empty(),
        "test-init ELF payload must not be empty"
    );
    let total_len = (INITRD_SYS_IO_START as usize)
        .checked_add(test_init_elf.len())
        .expect("initrd size overflow");
    let sys_io_end: u32 = total_len
        .try_into()
        .expect("initrd-test-guest exceeds u32::MAX bytes");

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&INITRD_HEADER_MAGIC.to_le_bytes());
    // Offsets [4..20] (`kloader_start`, `kloader_end`, `kernel_start`, `kernel_end`) stay 0:
    // PVH boot loads `kloader` (and its embedded `.kernel_image`) directly from the `kloader` ELF.
    buf[20..24].copy_from_slice(&INITRD_SYS_IO_START.to_le_bytes());
    buf[24..28].copy_from_slice(&sys_io_end.to_le_bytes());
    buf[INITRD_SYS_IO_START as usize..].copy_from_slice(test_init_elf);
    buf
}

pub fn write_test_guest_initrd(test_init_path: &Path, output_path: &Path) {
    let elf_bytes = fs::read(test_init_path).unwrap_or_else(|e| {
        panic!(
            "failed to read test-init ELF '{}': {e}",
            test_init_path.display()
        )
    });
    let initrd = pack_test_guest_initrd(&elf_bytes);
    fs::write(output_path, &initrd).unwrap_or_else(|e| {
        panic!(
            "failed to write initrd-test-guest '{}': {e}",
            output_path.display()
        )
    });
}

pub const INITRD_BUNDLE_MAGIC: [u8; 8] = *b"MVMMBNDL";
pub const INITRD_BUNDLE_VERSION: u32 = 1;
pub const INITRD_BUNDLE_HEADER_SIZE: usize = 64;

/// Packs a stripped PID 2 (`test-init`) ELF plus a 4 KiB-aligned `InitrdBundle`
/// trailer (`vm.toml` + `vmm-core-motor.cwasm` + L2 `kernel` + optional L2 `initramfs`)
/// into a standalone `initrd-passthrough` image (4 KiB-padded).
pub fn pack_passthrough_initrd(
    test_init_elf: &[u8],
    vm_toml: &[u8],
    core_cwasm: &[u8],
    l2_kernel: &[u8],
    l2_initramfs: &[u8],
) -> Vec<u8> {
    let mut buf = pack_test_guest_initrd(test_init_elf);
    let bundle_off = buf.len().next_multiple_of(4096);
    buf.resize(bundle_off, 0);

    let mut hdr = [0u8; INITRD_BUNDLE_HEADER_SIZE];
    hdr[0..8].copy_from_slice(&INITRD_BUNDLE_MAGIC);
    hdr[8..12].copy_from_slice(&INITRD_BUNDLE_VERSION.to_le_bytes());
    hdr[16..24].copy_from_slice(&(vm_toml.len() as u64).to_le_bytes());
    hdr[24..32].copy_from_slice(&(core_cwasm.len() as u64).to_le_bytes());
    hdr[32..40].copy_from_slice(&(l2_kernel.len() as u64).to_le_bytes());
    hdr[40..48].copy_from_slice(&(l2_initramfs.len() as u64).to_le_bytes());

    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(vm_toml);
    buf.extend_from_slice(core_cwasm);
    buf.extend_from_slice(l2_kernel);
    buf.extend_from_slice(l2_initramfs);

    let final_len = buf.len().next_multiple_of(4096);
    buf.resize(final_len, 0);
    buf
}

#[derive(Debug, Clone)]
pub struct TestGuestArtifacts {
    pub dir: PathBuf,
    pub kernel: PathBuf,
    pub kloader: PathBuf,
    pub test_init: PathBuf,
    pub initrd: PathBuf,
    pub vmm_core_motor_cwasm: PathBuf,
    pub nested_test_init: PathBuf,
    pub nested_initrd: PathBuf,
}

fn clear_host_rustup_env(cmd: &mut Command) {
    // Allow `tests/{kernel,kloader,test-init}/rust-toolchain.toml` to select the Motor OS
    // toolchain even when invoked from a host `stable` `cargo test` or `cargo run` process.
    cmd.env_remove("CARGO")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env("CARGO_NET_OFFLINE", "true");
}

/// Builds `tests/kernel`, `tests/kloader`, `tests/test-init` (both leaf and nested Ring-3 VMM
/// bootstrap), and packs `initrd-test-guest` + `initrd-test-guest-nested` under `target/test-guest/`.
pub fn build_test_guest() -> TestGuestArtifacts {
    let vmm_dir = ensure_vmm_artifacts();
    let root = repo_root();
    let tests_dir = root.join("tests");
    let out_dir = root.join("target/test-guest");
    let vmm_core_motor_cwasm = out_dir.join("vmm-core-motor.cwasm");
    let kernel = out_dir.join("kernel");
    let kloader = out_dir.join("kloader");
    let stripped_init = out_dir.join("test-init");
    let initrd = out_dir.join("initrd-test-guest");
    let stripped_nested = out_dir.join("test-init-nested");
    let nested_initrd = out_dir.join("initrd-test-guest-nested");

    if vmm_prebuilt() {
        for (artifact, label) in [
            (&kernel, "test-guest kernel"),
            (&kloader, "test-guest kloader"),
            (&stripped_init, "test-guest test-init"),
            (&initrd, "test-guest initrd"),
            (&vmm_core_motor_cwasm, "vmm-core-motor.cwasm"),
            (&stripped_nested, "test-guest test-init-nested"),
            (&nested_initrd, "test-guest initrd-nested"),
        ] {
            require_prebuilt_file(artifact, label);
        }
        return TestGuestArtifacts {
            dir: out_dir,
            kernel,
            kloader,
            test_init: stripped_init,
            initrd,
            vmm_core_motor_cwasm,
            nested_test_init: stripped_nested,
            nested_initrd,
        };
    }

    let obj_dir = out_dir.join("obj");
    fs::create_dir_all(&obj_dir).expect("failed to create target/test-guest/obj");

    fs::copy(vmm_dir.join("vmm-core-motor.cwasm"), &vmm_core_motor_cwasm)
        .expect("failed to copy vmm-core-motor.cwasm into target/test-guest");

    let mut kernel_cmd = Command::new(tests_dir.join("kernel/build.sh"));
    clear_host_rustup_env(&mut kernel_cmd);
    let status = kernel_cmd
        .arg("--release")
        .env("CARGO_TARGET_DIR", obj_dir.join("kernel"))
        .env("MOTO_BIN", &out_dir)
        .status()
        .expect("failed to execute tests/kernel/build.sh");
    assert!(status.success(), "tests/kernel/build.sh --release failed");

    let mut kloader_cmd = Command::new(tests_dir.join("kloader/build.sh"));
    clear_host_rustup_env(&mut kloader_cmd);
    let status = kloader_cmd
        .arg("--release")
        .env("CARGO_TARGET_DIR", obj_dir.join("kloader"))
        .env("MOTO_BIN", &out_dir)
        .status()
        .expect("failed to execute tests/kloader/build.sh");
    assert!(status.success(), "tests/kloader/build.sh --release failed");

    let test_init_dir = tests_dir.join("test-init");
    let test_init_obj = obj_dir.join("test-init");
    let mut init_cmd = Command::new("cargo");
    clear_host_rustup_env(&mut init_cmd);
    let status = init_cmd
        .current_dir(&test_init_dir)
        .arg("build")
        .arg("--offline")
        .arg("--release")
        .arg("--target")
        .arg("x86_64-unknown-motor")
        .env("CARGO_TARGET_DIR", &test_init_obj)
        .status()
        .expect("failed to invoke cargo build for tests/test-init");
    assert!(status.success(), "cargo build for tests/test-init failed");

    let unstripped_init = test_init_obj.join("x86_64-unknown-motor/release/test-init");
    let stripped_init = out_dir.join("test-init");
    let status = Command::new("strip")
        .arg("-o")
        .arg(&stripped_init)
        .arg(&unstripped_init)
        .status()
        .expect("failed to execute strip on test-init");
    assert!(status.success(), "strip failed for test-init");

    let initrd = out_dir.join("initrd-test-guest");
    write_test_guest_initrd(&stripped_init, &initrd);

    // Build nested `test-init` (`--features nested`), embedding `kloader`, leaf `initrd-test-guest`,
    // and `vmm-core-motor.cwasm` compiled from the byte-identical `vmm-core.wasm`.
    let nested_init_obj = obj_dir.join("test-init-nested");
    let mut nested_cmd = Command::new("cargo");
    clear_host_rustup_env(&mut nested_cmd);
    let status = nested_cmd
        .current_dir(&test_init_dir)
        .arg("build")
        .arg("--offline")
        .arg("--release")
        .arg("--features")
        .arg("nested")
        .arg("--target")
        .arg("x86_64-unknown-motor")
        .env("CARGO_TARGET_DIR", &nested_init_obj)
        .status()
        .expect("failed to invoke cargo build --features nested for tests/test-init");
    assert!(
        status.success(),
        "cargo build --features nested for tests/test-init failed"
    );

    let unstripped_nested = nested_init_obj.join("x86_64-unknown-motor/release/test-init");
    let stripped_nested = out_dir.join("test-init-nested");
    let status = Command::new("strip")
        .arg("-o")
        .arg(&stripped_nested)
        .arg(&unstripped_nested)
        .status()
        .expect("failed to execute strip on test-init-nested");
    assert!(status.success(), "strip failed for test-init-nested");

    let nested_initrd = out_dir.join("initrd-test-guest-nested");
    write_test_guest_initrd(&stripped_nested, &nested_initrd);

    let kernel = out_dir.join("kernel");
    let kloader = out_dir.join("kloader");
    for artifact in [
        &kernel,
        &kloader,
        &stripped_init,
        &initrd,
        &vmm_core_motor_cwasm,
        &stripped_nested,
        &nested_initrd,
    ] {
        assert!(
            artifact.is_file(),
            "expected test-guest artifact '{}' missing",
            artifact.display()
        );
    }

    TestGuestArtifacts {
        dir: out_dir,
        kernel,
        kloader,
        test_init: stripped_init,
        initrd,
        vmm_core_motor_cwasm,
        nested_test_init: stripped_nested,
        nested_initrd,
    }
}

pub fn ensure_test_guest_artifacts() -> &'static TestGuestArtifacts {
    static ARTIFACTS: OnceLock<TestGuestArtifacts> = OnceLock::new();
    ARTIFACTS.get_or_init(build_test_guest)
}

#[derive(Debug, Clone)]
pub struct LinuxAirlockArtifacts {
    pub dir: PathBuf,
    pub bzimage: PathBuf,
    pub airlock_ko: PathBuf,
    pub irqbypass_ko: PathBuf,
    pub kvm_ko: PathBuf,
    pub kvm_amd_ko: PathBuf,
    pub kvm_intel_ko: PathBuf,
    pub ioctl_check: PathBuf,
    pub hardening_test: PathBuf,
    pub ssh_key: PathBuf,
}

/// Builds the out-of-tree L1 Linux kernel (`target/linux-kbuild` from `.deps/linux-7.4`,
/// leaving `.deps/linux-7.4` untouched) plus out-of-tree `airlock.ko` (`vmm-core-kmod/`).
pub fn build_linux_airlock() -> LinuxAirlockArtifacts {
    let _ = ensure_vmm_artifacts();
    let root = repo_root();
    let out_dir = root.join("target/airlock");

    if !vmm_prebuilt() {
        let build_script = root.join("vmm-core-kmod/build.sh");
        let mut cmd = Command::new(&build_script);
        clear_host_rustup_env(&mut cmd);
        let status = cmd
            .status()
            .unwrap_or_else(|e| panic!("failed to execute '{}': {e}", build_script.display()));
        assert!(status.success(), "vmm-core-kmod/build.sh failed");
    }

    let bzimage = out_dir.join("bzImage");
    let airlock_ko = out_dir.join("airlock.ko");
    let irqbypass_ko = out_dir.join("irqbypass.ko");
    let kvm_ko = out_dir.join("kvm.ko");
    let kvm_amd_ko = out_dir.join("kvm-amd.ko");
    let kvm_intel_ko = out_dir.join("kvm-intel.ko");
    let ioctl_check = out_dir.join("airlock-ioctl-check");
    let hardening_test = out_dir.join("airlock-hardening-test");
    let ssh_key = out_dir.join("id_ed25519");

    for artifact in [
        &bzimage,
        &airlock_ko,
        &irqbypass_ko,
        &kvm_ko,
        &kvm_amd_ko,
        &kvm_intel_ko,
        &ioctl_check,
        &hardening_test,
        &ssh_key,
    ] {
        assert!(
            artifact.is_file(),
            "expected Linux airlock artifact '{}' missing",
            artifact.display()
        );
    }

    LinuxAirlockArtifacts {
        dir: out_dir,
        bzimage,
        airlock_ko,
        irqbypass_ko,
        kvm_ko,
        kvm_amd_ko,
        kvm_intel_ko,
        ioctl_check,
        hardening_test,
        ssh_key,
    }
}

pub fn ensure_linux_airlock_artifacts() -> &'static LinuxAirlockArtifacts {
    static AIRLOCK_ARTIFACTS: OnceLock<LinuxAirlockArtifacts> = OnceLock::new();
    AIRLOCK_ARTIFACTS.get_or_init(build_linux_airlock)
}

#[derive(Clone, Copy)]
pub enum CpioEntry<'a> {
    Dir { path: &'a str, mode: u32 },
    File { path: &'a str, mode: u32, data: &'a [u8] },
}

/// Packs a sequence of directories and files into a standard SVR4 `newc` (`070701`) cpio archive.
/// Linux's `init/initramfs.c` natively unpacks multiple concatenated compressed/uncompressed
/// `newc` archives, allowing fast in-memory overlays onto `initramfs.cpio.gz`.
pub fn pack_newc_cpio(entries: &[CpioEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ino: u32 = 300_000;

    let push_record = |out: &mut Vec<u8>, ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]| {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070701{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{filesize:08x}\
             {maj:08x}{min:08x}{rmaj:08x}{rmin:08x}{namesize:08x}{chksum:08x}",
            uid = 0u32,
            gid = 0u32,
            mtime = 0u32,
            filesize = data.len() as u32,
            maj = 0u32,
            min = 0u32,
            rmaj = 0u32,
            rmin = 0u32,
            chksum = 0u32,
        );
        debug_assert_eq!(hdr.len(), 110);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        let pad_hdr = (4 - (out.len() % 4)) % 4;
        out.resize(out.len() + pad_hdr, 0);
        out.extend_from_slice(data);
        let pad_data = (4 - (out.len() % 4)) % 4;
        out.resize(out.len() + pad_data, 0);
    };

    for entry in entries {
        ino += 1;
        match entry {
            CpioEntry::Dir { path, mode } => {
                let clean = path.trim_matches('/');
                push_record(&mut out, ino, 0o040000 | (mode & 0o7777), 2, clean, &[]);
            }
            CpioEntry::File { path, mode, data } => {
                let clean = path.trim_matches('/');
                push_record(&mut out, ino, 0o100000 | (mode & 0o7777), 1, clean, data);
            }
        }
    }

    push_record(&mut out, 0, 0, 1, "TRAILER!!!", &[]);
    out
}

pub fn append_cpio_overlay(base_initramfs: &[u8], entries: &[CpioEntry<'_>]) -> Vec<u8> {
    let overlay = pack_newc_cpio(entries);
    let aligned_base = base_initramfs.len().next_multiple_of(4);
    let mut combined = Vec::with_capacity(aligned_base + overlay.len());
    combined.extend_from_slice(base_initramfs);
    combined.resize(aligned_base, 0);
    combined.extend_from_slice(&overlay);
    combined
}

#[derive(Debug, Clone)]
pub struct NestedMotorOsArtifacts {
    pub l1_kloader: PathBuf,
    pub l1_initrd: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

pub(crate) fn run_imager(imager: &Path, args: &[&str]) {
    let status = Command::new(imager)
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("failed to execute '{}': {e}", imager.display()));
    assert!(
        status.success(),
        "imager command failed: {} {}",
        imager.display(),
        args.join(" ")
    );
}

pub fn ensure_motor_io_host_artifacts() -> &'static Path {
    static MOTOR_OUT: OnceLock<PathBuf> = OnceLock::new();
    MOTOR_OUT.get_or_init(|| {
        let _ = ensure_vmm_artifacts();
        let root = repo_root();
        let motor_out = root.join("target/motor");
        if vmm_prebuilt() {
            for artifact in [
                "motor-io-host-cwasm",
                "motor-io-host-wasm",
                "vmm-core.cwasm",
                "vmm-io.cwasm",
                "vmm-io.wasm",
            ] {
                require_prebuilt_file(&motor_out.join(artifact), artifact);
            }
            return motor_out;
        }
        let mut build_cmd = Command::new(root.join("tests/motor-io-host/build.sh"));
        clear_host_rustup_env(&mut build_cmd);
        let status = build_cmd
            .env("MOTO_VMM_OUT", &motor_out)
            .status()
            .expect("failed to execute tests/motor-io-host/build.sh");
        assert!(status.success(), "tests/motor-io-host/build.sh failed");
        motor_out
    })
}

fn build_nested_motor_os_artifacts() -> NestedMotorOsArtifacts {
    let guest = ensure_test_guest_artifacts();
    let motor_out = ensure_motor_io_host_artifacts();
    let moto_dir = motor_os_release_dir();
    let l1_initrd = moto_dir.join("initrd");
    let ssh_key = moto_dir.join("test.key");
    let l1_template_raw = motor_out.join("l1-nested-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_initrd, "Motor OS initrd");
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&l1_template_raw, "l1-nested-template.raw");
        return NestedMotorOsArtifacts {
            l1_kloader: guest.kloader.clone(),
            l1_initrd,
            l1_template_raw,
            ssh_key,
        };
    }

    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let stock_kloader = moto_dir.join("kloader");

    for required in [&imager, &qcow2, &l1_initrd, &stock_kloader, &ssh_key] {
        assert!(
            required.is_file(),
            "missing required Motor OS release artifact '{}'",
            required.display()
        );
    }

    let stage_dir = motor_out.join("nested-moto-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).expect("failed to create target/motor/nested-moto-stage");

    let l2_raw = stage_dir.join("l2-motor-os.raw");
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l2_raw.to_str().unwrap(),
            "--size",
            "256M",
        ],
    );

    let l2_net_toml = stage_dir.join("l2-sys-net.toml");
    fs::write(
        &l2_net_toml,
        "auto_icmp_echo_reply = true\n\
         loopback = true\n\
         max_icmp_error_rate = 200\n\
         max_rst_rate = 200\n\
         max_syn_cookie_rate = 1000\n\n\
         [devices.net0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         cidrs = [\"192.168.5.2/24\"]\n\
         dns_servers = [\"8.8.8.8\"]\n\n\
         [[devices.net0.routes]]\n\
         ip_network = \"0.0.0.0/0\"\n\
         gateway = \"192.168.5.1\"\n",
    )
    .expect("failed to write l2-sys-net.toml");
    run_imager(
        &imager,
        &[
            "put",
            l2_raw.to_str().unwrap(),
            l2_net_toml.to_str().unwrap(),
            "/system/cfg/sys-net.toml",
        ],
    );

    let l1_template_raw = motor_out.join("l1-nested-template.raw");
    let _ = fs::remove_file(&l1_template_raw);
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l1_template_raw.to_str().unwrap(),
            "--size",
            "768M",
        ],
    );

    let l1_init_cfg = stage_dir.join("l1-sys-init.cfg");
    fs::write(
        &l1_init_cfg,
        "tty:/system/services/sys-tty\n\
         strobe:/system/services/strobe\n\
         svc:328:/system/services/dns-resolver\n\
         svc:17404:/system/services/russhd /user/cfg/sshd.toml\n",
    )
    .expect("failed to write l1-sys-init.cfg");
    run_imager(
        &imager,
        &[
            "put",
            l1_template_raw.to_str().unwrap(),
            l1_init_cfg.to_str().unwrap(),
            "/system/cfg/sys-init.cfg",
        ],
    );
    run_imager(
        &imager,
        &[
            "mkdir",
            "--mode",
            "rwxrwxr-x",
            l1_template_raw.to_str().unwrap(),
            "/user/vm",
        ],
    );

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/user/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         pvh = \"/user/vm/kloader\"\n\
         initramfs = \"/user/vm/initrd\"\n\
         cmd_line = \"system-tty\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/user/vm/l2-motor-os.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         mtu = 1500\n\
         if_name = \"vmm0\"\n",
    )
    .expect("failed to write vm-l2.toml");

    for (src, dst, mode) in [
        (
            motor_out.join("motor-io-host-cwasm"),
            "/user/vm/motor-io-host-cwasm",
            None,
        ),
        (
            motor_out.join("motor-io-host-wasm"),
            "/user/vm/motor-io-host-wasm",
            None,
        ),
        (motor_out.join("vmm-core.cwasm"), "/user/vm/vmm-core.cwasm", None),
        (motor_out.join("vmm-io.cwasm"), "/user/vm/vmm-io.cwasm", None),
        (motor_out.join("vmm-io.wasm"), "/user/vm/vmm-io.wasm", None),
        (stock_kloader, "/user/vm/kloader", None),
        (l1_initrd.clone(), "/user/vm/initrd", None),
        (l2_raw, "/user/vm/l2-motor-os.raw", Some("rw-rw-r--")),
        (vm_l2_toml, "/user/vm/vm-l2.toml", None),
    ] {
        let l1_s = l1_template_raw.to_str().unwrap();
        let src_s = src.to_str().unwrap();
        if let Some(m) = mode {
            run_imager(&imager, &["put", "--mode", m, l1_s, src_s, dst]);
        } else {
            run_imager(&imager, &["put", l1_s, src_s, dst]);
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);

    NestedMotorOsArtifacts {
        l1_kloader: guest.kloader.clone(),
        l1_initrd,
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_nested_motor_os_artifacts() -> &'static NestedMotorOsArtifacts {
    static NESTED_MOTO: OnceLock<NestedMotorOsArtifacts> = OnceLock::new();
    NESTED_MOTO.get_or_init(build_nested_motor_os_artifacts)
}

#[derive(Debug, Clone)]
pub struct NestedLinuxInitrdArtifacts {
    pub l1_kloader: PathBuf,
    pub l1_initrd: PathBuf,
    pub l1_template_raw: PathBuf,
}

fn build_nested_linux_initrd_artifacts() -> NestedLinuxInitrdArtifacts {
    let guest = ensure_test_guest_artifacts();
    let motor_out = ensure_motor_io_host_artifacts();
    let moto_dir = motor_os_release_dir();
    let l1_initrd = moto_dir.join("initrd");
    let l1_template_raw = motor_out.join("l1-linux-initrd-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_initrd, "Motor OS initrd");
        require_prebuilt_file(&l1_template_raw, "l1-linux-initrd-template.raw");
        return NestedLinuxInitrdArtifacts {
            l1_kloader: guest.kloader.clone(),
            l1_initrd,
            l1_template_raw,
        };
    }

    let blobs = linux_blobs_dir();
    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let bzimage = blobs.join("bzImage");
    let initramfs = blobs.join("initramfs.cpio.gz");

    for required in [&imager, &qcow2, &l1_initrd, &bzimage, &initramfs] {
        assert!(
            required.is_file(),
            "missing required nested Linux initramfs artifact '{}'",
            required.display()
        );
    }

    let stage_dir = motor_out.join("nested-linux-initrd-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/motor/nested-linux-initrd-stage");

    let l1_template_raw = motor_out.join("l1-linux-initrd-template.raw");
    let _ = fs::remove_file(&l1_template_raw);
    convert_qcow2_to_raw(&qcow2, &l1_template_raw);

    run_imager(
        &imager,
        &[
            "mkdir",
            "--mode",
            "rwxrwxr-x",
            l1_template_raw.to_str().unwrap(),
            "/user/vm",
        ],
    );

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/user/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/user/vm/bzImage\"\n\
         initramfs = \"/user/vm/initramfs.cpio.gz\"\n\
         cmd_line = \"console=ttyS0 rdinit=/init\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n",
    )
    .expect("failed to write vm-l2.toml for nested Linux initramfs");

    for (src, dst) in [
        (
            motor_out.join("motor-io-host-cwasm"),
            "/user/vm/motor-io-host-cwasm",
        ),
        (
            motor_out.join("motor-io-host-wasm"),
            "/user/vm/motor-io-host-wasm",
        ),
        (motor_out.join("vmm-core.cwasm"), "/user/vm/vmm-core.cwasm"),
        (motor_out.join("vmm-io.cwasm"), "/user/vm/vmm-io.cwasm"),
        (motor_out.join("vmm-io.wasm"), "/user/vm/vmm-io.wasm"),
        (bzimage, "/user/vm/bzImage"),
        (initramfs, "/user/vm/initramfs.cpio.gz"),
        (vm_l2_toml, "/user/vm/vm-l2.toml"),
    ] {
        run_imager(
            &imager,
            &[
                "put",
                l1_template_raw.to_str().unwrap(),
                src.to_str().unwrap(),
                dst,
            ],
        );
    }

    let _ = fs::remove_dir_all(&stage_dir);

    NestedLinuxInitrdArtifacts {
        l1_kloader: guest.kloader.clone(),
        l1_initrd,
        l1_template_raw,
    }
}

pub fn ensure_nested_linux_initrd_artifacts() -> &'static NestedLinuxInitrdArtifacts {
    static NESTED_LINUX_INITRD: OnceLock<NestedLinuxInitrdArtifacts> = OnceLock::new();
    NESTED_LINUX_INITRD.get_or_init(build_nested_linux_initrd_artifacts)
}

#[derive(Debug, Clone)]
pub struct NestedAlpineArtifacts {
    pub l1_kloader: PathBuf,
    pub l1_initrd: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn copy_file_slice(src: &File, mut src_off: i64, dst: &File, mut dst_off: i64, mut remaining: usize) {
    while remaining > 0 {
        let n = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                &mut src_off,
                dst.as_raw_fd(),
                &mut dst_off,
                remaining,
                0,
            )
        };
        assert!(
            n > 0,
            "copy_file_range failed: {}",
            std::io::Error::last_os_error()
        );
        remaining -= n as usize;
    }
}

fn inject_ssh_pubkey_into_alpine_raw(alpine_raw: &Path, ssh_priv_key: &Path, stage_dir: &Path) {
    let keygen = Command::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(ssh_priv_key)
        .output()
        .expect("failed to invoke ssh-keygen -y");
    assert!(keygen.status.success(), "ssh-keygen -y failed");

    let ak_path = stage_dir.join("authorized_keys");
    fs::write(&ak_path, &keygen.stdout).expect("failed to write staged authorized_keys");

    let raw_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(alpine_raw)
        .expect("failed to open scratch alpine.raw");
    let mut part_entry = [0u8; 8];
    raw_file
        .read_exact_at(&mut part_entry, 0x1be + 2 * 16 + 8)
        .expect("failed to read MBR partition 3 entry");
    let start_sec = u32::from_le_bytes(part_entry[0..4].try_into().unwrap()) as u64;
    let num_sec = u32::from_le_bytes(part_entry[4..8].try_into().unwrap()) as u64;
    let part_off = (start_sec * 512) as i64;
    let part_len = (num_sec * 512) as usize;

    let part3_path = stage_dir.join("part3.ext4");
    {
        let part3_out = File::create(&part3_path).expect("failed to create part3.ext4");
        copy_file_slice(&raw_file, part_off, &part3_out, 0, part_len);
    }

    let _ = Command::new("/usr/sbin/e2fsck")
        .arg("-fy")
        .arg(&part3_path)
        .output()
        .expect("failed to run pre-debugfs e2fsck on part3.ext4");

    let cmds = format!(
        "mkdir /root/.ssh\n\
         set_inode_field /root/.ssh mode 040700\n\
         set_inode_field /root/.ssh uid 0\n\
         set_inode_field /root/.ssh gid 0\n\
         write {} /root/.ssh/authorized_keys\n\
         set_inode_field /root/.ssh/authorized_keys mode 0100600\n\
         set_inode_field /root/.ssh/authorized_keys uid 0\n\
         set_inode_field /root/.ssh/authorized_keys gid 0\n",
        ak_path.display()
    );
    let mut debugfs = Command::new("/usr/sbin/debugfs")
        .arg("-w")
        .arg(&part3_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn /usr/sbin/debugfs");
    debugfs
        .stdin
        .take()
        .unwrap()
        .write_all(cmds.as_bytes())
        .expect("failed to feed commands to debugfs");
    let debugfs_out = debugfs.wait_with_output().expect("debugfs wait failed");
    assert!(
        debugfs_out.status.success(),
        "debugfs failed: {}",
        String::from_utf8_lossy(&debugfs_out.stderr)
    );

    let _ = Command::new("/usr/sbin/e2fsck")
        .arg("-fy")
        .arg(&part3_path)
        .output()
        .expect("failed to run post-debugfs e2fsck on part3.ext4");

    {
        let part3_in = File::open(&part3_path).expect("failed to reopen part3.ext4");
        copy_file_slice(&part3_in, 0, &raw_file, part_off, part_len);
    }
    let _ = fs::remove_file(&part3_path);
}

fn build_nested_alpine_artifacts() -> NestedAlpineArtifacts {
    let guest = ensure_test_guest_artifacts();
    let motor_out = ensure_motor_io_host_artifacts();
    let moto_dir = motor_os_release_dir();
    let l1_initrd = moto_dir.join("initrd");
    let ssh_key = moto_dir.join("test.key");
    let l1_template_raw = motor_out.join("l1-alpine-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_initrd, "Motor OS initrd");
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&l1_template_raw, "l1-alpine-template.raw");
        return NestedAlpineArtifacts {
            l1_kloader: guest.kloader.clone(),
            l1_initrd,
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let bzimage = blobs.join("bzImage");
    let src_alpine = blobs.join("alpine.raw");

    for required in [&imager, &qcow2, &l1_initrd, &ssh_key, &bzimage, &src_alpine] {
        assert!(
            required.is_file(),
            "missing required nested Alpine Linux artifact '{}'",
            required.display()
        );
    }

    let stage_dir = motor_out.join("nested-alpine-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).expect("failed to create target/motor/nested-alpine-stage");

    let l2_alpine = stage_dir.join("alpine.raw");
    copy_sparse_raw(&src_alpine, &l2_alpine);
    inject_ssh_pubkey_into_alpine_raw(&l2_alpine, &ssh_key, &stage_dir);

    let l1_template_raw = motor_out.join("l1-alpine-template.raw");
    let _ = fs::remove_file(&l1_template_raw);
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l1_template_raw.to_str().unwrap(),
            "--size",
            "2G",
        ],
    );

    let l1_init_cfg = stage_dir.join("l1-sys-init.cfg");
    fs::write(
        &l1_init_cfg,
        "tty:/system/services/sys-tty\n\
         strobe:/system/services/strobe\n\
         svc:328:/system/services/dns-resolver\n\
         svc:17404:/system/services/russhd /user/cfg/sshd.toml\n",
    )
    .expect("failed to write l1-sys-init.cfg");
    run_imager(
        &imager,
        &[
            "put",
            l1_template_raw.to_str().unwrap(),
            l1_init_cfg.to_str().unwrap(),
            "/system/cfg/sys-init.cfg",
        ],
    );
    run_imager(
        &imager,
        &[
            "mkdir",
            "--mode",
            "rwxrwxr-x",
            l1_template_raw.to_str().unwrap(),
            "/user/vm",
        ],
    );

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/user/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/user/vm/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/user/vm/alpine.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         mtu = 1500\n\
         if_name = \"vmm0:192.168.8.1/24\"\n",
    )
    .expect("failed to write vm-l2.toml for nested Alpine");

    for (src, dst, mode) in [
        (
            motor_out.join("motor-io-host-cwasm"),
            "/user/vm/motor-io-host-cwasm",
            None,
        ),
        (
            motor_out.join("motor-io-host-wasm"),
            "/user/vm/motor-io-host-wasm",
            None,
        ),
        (motor_out.join("vmm-core.cwasm"), "/user/vm/vmm-core.cwasm", None),
        (motor_out.join("vmm-io.cwasm"), "/user/vm/vmm-io.cwasm", None),
        (motor_out.join("vmm-io.wasm"), "/user/vm/vmm-io.wasm", None),
        (bzimage, "/user/vm/bzImage", None),
        (l2_alpine, "/user/vm/alpine.raw", Some("rw-rw-r--")),
        (vm_l2_toml, "/user/vm/vm-l2.toml", None),
    ] {
        let l1_s = l1_template_raw.to_str().unwrap();
        let src_s = src.to_str().unwrap();
        if let Some(m) = mode {
            run_imager(&imager, &["put", "--mode", m, l1_s, src_s, dst]);
        } else {
            run_imager(&imager, &["put", l1_s, src_s, dst]);
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);

    NestedAlpineArtifacts {
        l1_kloader: guest.kloader.clone(),
        l1_initrd,
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_nested_alpine_artifacts() -> &'static NestedAlpineArtifacts {
    static NESTED_ALPINE: OnceLock<NestedAlpineArtifacts> = OnceLock::new();
    NESTED_ALPINE.get_or_init(build_nested_alpine_artifacts)
}

pub fn ensure_vmm_artifacts() -> &'static Path {
    static ARTIFACT_DIR: OnceLock<PathBuf> = OnceLock::new();
    ARTIFACT_DIR.get_or_init(|| {
        let root = repo_root();
        let target_dir = root.join("target/x86_64-unknown-linux-musl/release");
        if !vmm_prebuilt() {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let status = Command::new(&cargo)
                .arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("-p")
                .arg("vmm-core-host")
                .arg("-p")
                .arg("vmm-io-host")
                .arg("--release")
                .arg("--target=x86_64-unknown-linux-musl")
                .status()
                .expect("failed to invoke cargo build for wasm-vmm host/guest artifacts");
            assert!(
                status.success(),
                "cargo build for x86_64-unknown-linux-musl release artifacts failed"
            );
        }

        for artifact in [
            "vmm-io-host-cwasm",
            "vmm-io-host-wasm",
            "vmm-core-host-cwasm",
            "vmm-core-host-wasm",
            "vmm-io.cwasm",
            "vmm-io.wasm",
            "vmm-core.cwasm",
            "vmm-core-motor.cwasm",
            "vmm-core.wasm",
        ] {
            let p = target_dir.join(artifact);
            assert!(
                p.is_file(),
                "expected built artifact '{}' missing",
                p.display()
            );
        }
        target_dir
    })
}

pub struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    pub fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("wasm-vmm-test-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temporary test directory");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct HostLock {
    _guard: MutexGuard<'static, ()>,
    lock_file: File,
}

impl HostLock {
    fn acquire(mutex: &'static Mutex<()>, lock_path: &Path) -> Self {
        let guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .unwrap_or_else(|e| panic!("failed to open lock file '{}': {e}", lock_path.display()));
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        assert_eq!(
            rc,
            0,
            "flock('{}') failed: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        );
        Self {
            _guard: guard,
            lock_file: file,
        }
    }
}

impl Drop for HostLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn acquire_linux_lock() -> HostLock {
    static LINUX_MUTEX: Mutex<()> = Mutex::new(());
    let uid = unsafe { libc::getuid() };
    let path = std::env::var_os("LINUX_VM_LOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/wasm-vmm-linux.{uid}.lock")));
    HostLock::acquire(&LINUX_MUTEX, &path)
}

pub fn acquire_motor_os_lock() -> HostLock {
    static MOTOR_MUTEX: Mutex<()> = Mutex::new(());
    let uid = unsafe { libc::getuid() };
    let path = std::env::var_os("MOTO_QEMU_LOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/motor-os-qemu.{uid}.lock")));
    HostLock::acquire(&MOTOR_MUTEX, &path)
}

pub fn use_network_tap(tap_name: &str, setup_hint: &str) -> bool {
    if std::env::var_os("VMM_TEST_NO_NET").is_some() {
        return false;
    }
    let sysfs = Path::new("/sys/class/net").join(tap_name);
    assert!(
        sysfs.exists(),
        "host TAP interface '{tap_name}' not found ({setup_hint}); create the TAP device or set VMM_TEST_NO_NET=1"
    );
    true
}

pub fn copy_sparse_raw(src: &Path, dst: &Path) {
    let status = Command::new("cp")
        .arg("--reflink=auto")
        .arg("--sparse=always")
        .arg(src)
        .arg(dst)
        .status()
        .expect("failed to execute cp for sparse raw disk image");
    assert!(
        status.success(),
        "cp failed copying '{}' -> '{}'",
        src.display(),
        dst.display()
    );
}

pub fn convert_qcow2_to_raw(src_qcow2: &Path, dst_raw: &Path) {
    if vmm_prebuilt() {
        if src_qcow2.file_name().and_then(|n| n.to_str()) == Some("motor-os.qcow2") {
            let prebuilt_raw = repo_root().join("target/airlock/motor-os-pt-all-template.raw");
            require_prebuilt_file(&prebuilt_raw, "motor-os raw template");
            copy_sparse_raw(&prebuilt_raw, dst_raw);
            return;
        }
        panic!(
            "VMM_PREBUILT=1: cannot convert '{}' without qemu-img",
            src_qcow2.display()
        );
    }
    let status = Command::new("qemu-img")
        .arg("convert")
        .arg("-f")
        .arg("qcow2")
        .arg("-O")
        .arg("raw")
        .arg(src_qcow2)
        .arg(dst_raw)
        .status()
        .expect("failed to execute qemu-img (must be on PATH to convert Motor OS qcow2)");
    assert!(
        status.success(),
        "qemu-img convert failed for '{}' -> '{}'",
        src_qcow2.display(),
        dst_raw.display()
    );
}

struct ProcessGroupGuard {
    child: Child,
    armed: bool,
}

impl ProcessGroupGuard {
    fn new(child: Child) -> Self {
        Self { child, armed: true }
    }

    fn kill_group(&mut self) {
        let pgid = self.child.id() as libc::pid_t;
        if pgid > 0 {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.kill_group();
        }
    }
}

struct SerialCapture {
    buf: Vec<u8>,
    eof: bool,
}

/// Boots `wasm-vmm` in `mode` using `config_body`, waits until `expected_banner` appears
/// on the guest serial console, immediately sends `Ctrl-a q` (`\x01q`) to shut down the
/// VM cleanly, and asserts exit status `0`.
pub fn boot_and_shutdown(
    test_name: &str,
    mode: VmmMode,
    tmp: &TempTestDir,
    config_body: &str,
    expected_banner: &str,
    boot_timeout: Duration,
) {
    let target_dir = ensure_vmm_artifacts();
    let config_path = tmp.path().join("vm.toml");
    let log_path = tmp.path().join("vmm.log");
    let full_config = format!(
        "log_file = \"{}\"\nlog_level = \"info\"\n{config_body}",
        log_path.display()
    );
    fs::write(&config_path, &full_config).expect("failed to write test vm.toml");

    let (io_host, io_mod, core_host, core_mod) = match mode {
        VmmMode::Cwasm => (
            target_dir.join("vmm-io-host-cwasm"),
            target_dir.join("vmm-io.cwasm"),
            target_dir.join("vmm-core-host-cwasm"),
            target_dir.join("vmm-core.cwasm"),
        ),
        VmmMode::Wasm => (
            target_dir.join("vmm-io-host-wasm"),
            target_dir.join("vmm-io.wasm"),
            target_dir.join("vmm-core-host-wasm"),
            target_dir.join("vmm-core.wasm"),
        ),
    };

    let mut cmd = Command::new(&io_host);
    cmd.current_dir(tmp.path())
        .arg("-c")
        .arg(&config_path)
        .arg("-w")
        .arg(&io_mod)
        .arg("--core-host")
        .arg(&core_host)
        .arg("--core-wasm")
        .arg(&core_mod)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", io_host.display()));
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut guard = ProcessGroupGuard::new(child);

    let state = Arc::new((
        Mutex::new(SerialCapture {
            buf: Vec::with_capacity(8192),
            eof: false,
        }),
        Condvar::new(),
    ));
    let state_reader = Arc::clone(&state);
    let stdout_handle = thread::spawn(move || {
        let mut chunk = [0u8; 512];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    let (lock, cvar) = &*state_reader;
                    lock.lock().unwrap().eof = true;
                    cvar.notify_all();
                    break;
                }
                Ok(n) => {
                    let (lock, cvar) = &*state_reader;
                    lock.lock().unwrap().buf.extend_from_slice(&chunk[..n]);
                    cvar.notify_all();
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let (lock, cvar) = &*state_reader;
                    lock.lock().unwrap().eof = true;
                    cvar.notify_all();
                    break;
                }
            }
        }
    });

    let stderr_handle = thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stderr.read_to_end(&mut out);
        out
    });

    let deadline = Instant::now() + boot_timeout;
    let banner_bytes = expected_banner.as_bytes();
    let booted = {
        let (lock, cvar) = &*state;
        let mut cap = lock.lock().unwrap();
        loop {
            if cap
                .buf
                .windows(banner_bytes.len())
                .any(|w| w == banner_bytes)
            {
                break true;
            }
            if cap.eof {
                break false;
            }
            let now = Instant::now();
            if now >= deadline {
                break false;
            }
            let (next_cap, _) = cvar.wait_timeout(cap, deadline - now).unwrap();
            cap = next_cap;
        }
    };

    let format_diag = |reason: &str, serial: &[u8], stderr_bytes: &[u8]| -> String {
        let vmm_log = fs::read_to_string(&log_path).unwrap_or_default();
        format!(
            "[{test_name} ({})] {reason}\n--- vm.toml ---\n{full_config}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm.log ---\n{vmm_log}",
            mode.as_str(),
            String::from_utf8_lossy(serial),
            String::from_utf8_lossy(stderr_bytes),
        )
    };

    if !booted {
        guard.kill_group();
        guard.armed = false;
        drop(stdin);
        let _ = stdout_handle.join();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        let serial = state.0.lock().unwrap().buf.clone();
        panic!(
            "{}",
            format_diag(
                &format!(
                    "did not observe expected banner {expected_banner:?} within {boot_timeout:?}"
                ),
                &serial,
                &stderr_bytes,
            )
        );
    }

    // Immediately send `Ctrl-a q` to request clean VMM shutdown.
    let _ = stdin.write_all(b"\x01q");
    let _ = stdin.flush();
    drop(stdin);

    let shutdown_deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        match guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= shutdown_deadline => break None,
            None => thread::sleep(Duration::from_millis(20)),
        }
    };

    if exit_status.is_none() {
        guard.kill_group();
        guard.armed = false;
    }
    let _ = stdout_handle.join();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    let serial = state.0.lock().unwrap().buf.clone();

    let Some(status) = exit_status else {
        panic!(
            "{}",
            format_diag(
                "VM failed to exit within 10s after Ctrl-a q",
                &serial,
                &stderr_bytes
            )
        );
    };

    assert!(
        status.success(),
        "{}",
        format_diag(
            &format!("VM exited with non-zero status: {status}"),
            &serial,
            &stderr_bytes,
        )
    );
}

/// Boots `wasm-vmm` in `mode` using `config_body` WITHOUT sending `Ctrl-a q`, waiting for the
/// guest to shut itself down autonomously (e.g. via ACPI S5), asserts exit status `0`, and
/// returns the captured serial console output.
pub fn boot_until_autonomous_exit(
    test_name: &str,
    mode: VmmMode,
    tmp: &TempTestDir,
    config_body: &str,
    timeout: Duration,
) -> String {
    let target_dir = ensure_vmm_artifacts();
    let config_path = tmp.path().join("vm.toml");
    let log_path = tmp.path().join("vmm.log");
    let full_config = format!(
        "log_file = \"{}\"\nlog_level = \"info\"\n{config_body}",
        log_path.display()
    );
    fs::write(&config_path, &full_config).expect("failed to write test vm.toml");

    let (io_host, io_mod, core_host, core_mod) = match mode {
        VmmMode::Cwasm => (
            target_dir.join("vmm-io-host-cwasm"),
            target_dir.join("vmm-io.cwasm"),
            target_dir.join("vmm-core-host-cwasm"),
            target_dir.join("vmm-core.cwasm"),
        ),
        VmmMode::Wasm => (
            target_dir.join("vmm-io-host-wasm"),
            target_dir.join("vmm-io.wasm"),
            target_dir.join("vmm-core-host-wasm"),
            target_dir.join("vmm-core.wasm"),
        ),
    };

    let mut cmd = Command::new(&io_host);
    cmd.current_dir(tmp.path())
        .arg("-c")
        .arg(&config_path)
        .arg("-w")
        .arg(&io_mod)
        .arg("--core-host")
        .arg(&core_host)
        .arg("--core-wasm")
        .arg(&core_mod)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", io_host.display()));
    let _stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut guard = ProcessGroupGuard::new(child);

    let stdout_handle = thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        out
    });
    let stderr_handle = thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stderr.read_to_end(&mut out);
        out
    });

    let deadline = Instant::now() + timeout;
    let exit_status = loop {
        match guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= deadline => break None,
            None => thread::sleep(Duration::from_millis(10)),
        }
    };

    if exit_status.is_none() {
        guard.kill_group();
        guard.armed = false;
    }
    drop(_stdin);
    let serial_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    let format_diag = |reason: &str| -> String {
        let vmm_log = fs::read_to_string(&log_path).unwrap_or_default();
        format!(
            "[{test_name} ({})] {reason}\n--- vm.toml ---\n{full_config}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm.log ---\n{vmm_log}",
            mode.as_str(),
            String::from_utf8_lossy(&serial_bytes),
            String::from_utf8_lossy(&stderr_bytes),
        )
    };

    let Some(status) = exit_status else {
        panic!(
            "{}",
            format_diag(&format!(
                "VM did not shut down autonomously within {timeout:?}"
            ))
        );
    };

    assert!(
        status.success(),
        "{}",
        format_diag(&format!("VM exited with non-zero status: {status}"))
    );

    String::from_utf8_lossy(&serial_bytes).into_owned()
}

fn open_raw_pty() -> (File, RawFd) {
    let mut master_fd: RawFd = -1;
    let mut slave_fd: RawFd = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    assert_eq!(
        rc,
        0,
        "openpty failed: {}",
        std::io::Error::last_os_error()
    );
    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave_fd, &mut tio) == 0 {
            libc::cfmakeraw(&mut tio);
            let _ = libc::tcsetattr(slave_fd, libc::TCSANOW, &tio);
        }
    }
    let master = unsafe { File::from_raw_fd(master_fd) };
    (master, slave_fd)
}

pub struct L0LaunchSpec<'a> {
    pub engine: L0Engine,
    pub tmp: &'a TempTestDir,
    pub num_cpus: u32,
    pub mem_size: &'a str,
    pub pvh_kernel: &'a Path,
    pub initramfs: &'a Path,
    pub cmd_line: &'a str,
    pub iommu: bool,
    pub disk_raw: Option<&'a Path>,
    pub tap_if_name: Option<&'a str>,
}

struct L0Session {
    engine: L0Engine,
    desc: String,
    log_path: PathBuf,
    guard: ProcessGroupGuard,
    stdin: Box<dyn Write + Send>,
    state: Arc<(Mutex<SerialCapture>, Condvar)>,
    stdout_handle: thread::JoinHandle<()>,
    stderr_handle: thread::JoinHandle<Vec<u8>>,
}

impl L0Session {
    fn spawn(spec: &L0LaunchSpec<'_>) -> Self {
        let log_path = spec.tmp.path().join("vmm-l0.log");
        let (child, stdin, mut stdout, mut stderr, desc): (
            Child,
            Box<dyn Write + Send>,
            Box<dyn Read + Send>,
            std::process::ChildStderr,
            String,
        ) = match spec.engine {
            L0Engine::Wasm(mode) => {
                let target_dir = ensure_vmm_artifacts();
                let blk_section = match spec.disk_raw {
                    Some(d) => format!("blk = [\"{}\"]\n", d.display()),
                    None => String::from("blk = []\n"),
                };
                let net_section = match spec.tap_if_name {
                    Some(tap) => format!(
                        "\n[net.dev0]\n\
                         mac = \"a4:a1:c2:00:00:01\"\n\
                         mtu = 1500\n\
                         if_name = \"{tap}\"\n"
                    ),
                    None => String::new(),
                };
                let iommu_line = if spec.iommu { "iommu = true\n" } else { "" };
                let config_path = spec.tmp.path().join("vm-l0.toml");
                let full_config = format!(
                    "log_file = \"{}\"\n\
                     log_level = \"info\"\n\
                     pvh = \"{}\"\n\
                     initramfs = \"{}\"\n\
                     cmd_line = \"{}\"\n\
                     num_cpus = {}\n\
                     mem_size = \"{}\"\n\
                     {iommu_line}{blk_section}{net_section}",
                    log_path.display(),
                    spec.pvh_kernel.display(),
                    spec.initramfs.display(),
                    spec.cmd_line,
                    spec.num_cpus,
                    spec.mem_size,
                );
                fs::write(&config_path, &full_config).expect("failed to write L0 vm.toml");

                let (io_host, io_mod, core_host, core_mod) = match mode {
                    VmmMode::Cwasm => (
                        target_dir.join("vmm-io-host-cwasm"),
                        target_dir.join("vmm-io.cwasm"),
                        target_dir.join("vmm-core-host-cwasm"),
                        target_dir.join("vmm-core.cwasm"),
                    ),
                    VmmMode::Wasm => (
                        target_dir.join("vmm-io-host-wasm"),
                        target_dir.join("vmm-io.wasm"),
                        target_dir.join("vmm-core-host-wasm"),
                        target_dir.join("vmm-core.wasm"),
                    ),
                };

                let mut cmd = Command::new(&io_host);
                cmd.current_dir(spec.tmp.path())
                    .arg("-c")
                    .arg(&config_path)
                    .arg("-w")
                    .arg(&io_mod)
                    .arg("--core-host")
                    .arg(&core_host)
                    .arg("--core-wasm")
                    .arg(&core_mod)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .process_group(0);

                let mut child = cmd
                    .spawn()
                    .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", io_host.display()));
                let cin = child.stdin.take().expect("piped stdin");
                let cout = child.stdout.take().expect("piped stdout");
                let cerr = child.stderr.take().expect("piped stderr");
                (
                    child,
                    Box::new(cin),
                    Box::new(cout),
                    cerr,
                    format!("--- vm-l0.toml ---\n{full_config}"),
                )
            }
            L0Engine::Chv => {
                let chv_bin = find_chv_binary();
                let (pty_master, slave_fd) = open_raw_pty();
                let slave_dup = unsafe { libc::dup(slave_fd) };
                assert!(slave_dup >= 0, "dup(slave_fd) failed");
                let slave_in = unsafe { File::from_raw_fd(slave_fd) };
                let slave_out = unsafe { File::from_raw_fd(slave_dup) };
                let master_reader = pty_master.try_clone().expect("clone pty_master");

                let mut cmd = Command::new(&chv_bin);
                cmd.current_dir(spec.tmp.path())
                    .arg("--cpus")
                    .arg(format!("boot={},nested=on", spec.num_cpus))
                    .arg("--memory")
                    .arg(format!("size={},thp=on", spec.mem_size))
                    .arg("--console")
                    .arg("off")
                    .arg("--serial")
                    .arg("tty")
                    .arg("--log-file")
                    .arg(&log_path)
                    .arg("--kernel")
                    .arg(spec.pvh_kernel)
                    .arg("--initramfs")
                    .arg(spec.initramfs)
                    .arg("--cmdline")
                    .arg(spec.cmd_line);

                let iommu_opt = if spec.iommu { "virtio" } else { "off" };
                cmd.arg("--rng").arg(format!(
                    "src=/dev/urandom,iommu={iommu_opt},pci_device_id=4"
                ));
                if let Some(disk) = spec.disk_raw {
                    cmd.arg("--disk").arg(format!(
                        "path={},image_type=raw,iommu={iommu_opt},pci_device_id=2",
                        disk.display()
                    ));
                }
                if let Some(tap) = spec.tap_if_name {
                    cmd.arg("--net").arg(format!(
                        "tap={tap},mac=a4:a1:c2:00:00:01,iommu={iommu_opt},pci_device_id=3"
                    ));
                }

                let cmd_debug = format!("{cmd:?}");
                cmd.stdin(Stdio::from(slave_in))
                    .stdout(Stdio::from(slave_out))
                    .stderr(Stdio::piped())
                    .process_group(0);

                let mut child = cmd
                    .spawn()
                    .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", chv_bin.display()));
                let cerr = child.stderr.take().expect("piped stderr");
                (
                    child,
                    Box::new(pty_master),
                    Box::new(master_reader),
                    cerr,
                    format!("--- chv command ---\n{cmd_debug}"),
                )
            }
        };

        let guard = ProcessGroupGuard::new(child);
        let state = Arc::new((
            Mutex::new(SerialCapture {
                buf: Vec::with_capacity(65536),
                eof: false,
            }),
            Condvar::new(),
        ));
        let state_reader = Arc::clone(&state);
        let stdout_handle = thread::spawn(move || {
            let mut chunk = [0u8; 512];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().eof = true;
                        cvar.notify_all();
                        break;
                    }
                    Ok(n) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().buf.extend_from_slice(&chunk[..n]);
                        cvar.notify_all();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().eof = true;
                        cvar.notify_all();
                        break;
                    }
                }
            }
        });
        let stderr_handle = thread::spawn(move || {
            let mut out = Vec::new();
            let _ = stderr.read_to_end(&mut out);
            out
        });

        Self {
            engine: spec.engine,
            desc,
            log_path,
            guard,
            stdin,
            state,
            stdout_handle,
            stderr_handle,
        }
    }

    fn fail(mut self, suite: &str, l1_label: &str, reason: impl AsRef<str>) -> ! {
        self.guard.kill_group();
        self.guard.armed = false;
        drop(self.stdin);
        let _ = self.stdout_handle.join();
        let stderr_bytes = self.stderr_handle.join().unwrap_or_default();
        let serial = self.state.0.lock().unwrap().buf.clone();
        let vmm_log = fs::read_to_string(&self.log_path).unwrap_or_default();
        panic!(
            "[{suite} (l0={}, l1={l1_label})] {}\n{}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm-l0.log ---\n{vmm_log}",
            self.engine.as_str(),
            reason.as_ref(),
            self.desc,
            String::from_utf8_lossy(&serial),
            String::from_utf8_lossy(&stderr_bytes),
        );
    }

    fn finish_from_l1_rush(mut self, suite: &str, l1_label: &str) {
        match self.engine {
            L0Engine::Wasm(_) => {
                let _ = self.stdin.write_all(b"\x01q");
                let _ = self.stdin.flush();
            }
            L0Engine::Chv => {
                let _ = self.stdin.write_all(b"exit\r");
                let _ = self.stdin.flush();
            }
        }
        let shutdown_deadline = Instant::now() + Duration::from_secs(12);
        let exit_status = loop {
            match self.guard.child.try_wait().expect("try_wait failed") {
                Some(status) => {
                    self.guard.armed = false;
                    break Some(status);
                }
                None if Instant::now() >= shutdown_deadline => break None,
                None => thread::sleep(Duration::from_millis(20)),
            }
        };
        drop(self.stdin);
        if exit_status.is_none() {
            self.guard.kill_group();
            self.guard.armed = false;
        }
        let _ = self.stdout_handle.join();
        let stderr_bytes = self.stderr_handle.join().unwrap_or_default();
        let serial = self.state.0.lock().unwrap().buf.clone();
        let vmm_log = fs::read_to_string(&self.log_path).unwrap_or_default();

        let Some(status) = exit_status else {
            panic!(
                "[{suite} (l0={}, l1={l1_label})] L0 VM failed to exit within 12s\n{}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm-l0.log ---\n{vmm_log}",
                self.engine.as_str(),
                self.desc,
                String::from_utf8_lossy(&serial),
                String::from_utf8_lossy(&stderr_bytes),
            );
        };
        assert!(
            status.success(),
            "[{suite} (l0={}, l1={l1_label})] L0 VM exited with non-zero status: {status}\n{}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm-l0.log ---\n{vmm_log}",
            self.engine.as_str(),
            self.desc,
            String::from_utf8_lossy(&serial),
            String::from_utf8_lossy(&stderr_bytes),
        );
    }

    fn finish_from_l1_linux(mut self, suite: &str, l1_label: &str) {
        let _ = self.stdin.write_all(b"poweroff -f\n");
        let _ = self.stdin.flush();
        let shutdown_deadline = Instant::now() + Duration::from_secs(15);
        let exit_status = loop {
            match self.guard.child.try_wait().expect("try_wait failed") {
                Some(status) => {
                    self.guard.armed = false;
                    break Some(status);
                }
                None if Instant::now() >= shutdown_deadline => break None,
                None => thread::sleep(Duration::from_millis(20)),
            }
        };
        drop(self.stdin);
        if exit_status.is_none() {
            self.guard.kill_group();
            self.guard.armed = false;
        }
        let _ = self.stdout_handle.join();
        let stderr_bytes = self.stderr_handle.join().unwrap_or_default();
        let serial = self.state.0.lock().unwrap().buf.clone();
        let vmm_log = fs::read_to_string(&self.log_path).unwrap_or_default();

        let Some(status) = exit_status else {
            panic!(
                "[{suite} (l0={}, l1={l1_label})] L0 Linux VM failed to exit within 15s after poweroff -f\n{}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm-l0.log ---\n{vmm_log}",
                self.engine.as_str(),
                self.desc,
                String::from_utf8_lossy(&serial),
                String::from_utf8_lossy(&stderr_bytes),
            );
        };
        assert!(
            status.success(),
            "[{suite} (l0={}, l1={l1_label})] L0 Linux VM exited with non-zero status: {status}\n{}\n--- serial stdout ---\n{}\n--- stderr ---\n{}\n--- vmm-l0.log ---\n{vmm_log}",
            self.engine.as_str(),
            self.desc,
            String::from_utf8_lossy(&serial),
            String::from_utf8_lossy(&stderr_bytes),
        );
    }
}

pub struct L0LinuxLaunchSpec<'a> {
    pub engine: L0Engine,
    pub tmp: &'a TempTestDir,
    pub num_cpus: u32,
    pub mem_size: &'a str,
    pub bzimage: &'a Path,
    pub initramfs: Option<&'a Path>,
    pub cmd_line: &'a str,
    pub iommu: bool,
    pub chv_rng: bool,
    pub disk_raw: Option<&'a Path>,
    pub tap_if_name: Option<&'a str>,
}

impl L0Session {
    fn spawn_linux(spec: &L0LinuxLaunchSpec<'_>) -> Self {
        let log_path = spec.tmp.path().join("vmm-l0.log");
        let (child, stdin, mut stdout, mut stderr, desc): (
            Child,
            Box<dyn Write + Send>,
            Box<dyn Read + Send>,
            std::process::ChildStderr,
            String,
        ) = match spec.engine {
            L0Engine::Wasm(mode) => {
                let target_dir = ensure_vmm_artifacts();
                let initramfs_line = match spec.initramfs {
                    Some(p) => format!("initramfs = \"{}\"\n", p.display()),
                    None => String::new(),
                };
                let blk_section = match spec.disk_raw {
                    Some(d) => format!("blk = [\"{}\"]\n", d.display()),
                    None => String::from("blk = []\n"),
                };
                let net_section = match spec.tap_if_name {
                    Some(tap) => format!(
                        "\n[net.dev0]\n\
                         mac = \"a4:a1:c2:00:00:01\"\n\
                         mtu = 1500\n\
                         if_name = \"{tap}\"\n"
                    ),
                    None => String::new(),
                };
                let iommu_line = if spec.iommu { "iommu = true\n" } else { "" };
                let config_path = spec.tmp.path().join("vm-l0.toml");
                let full_config = format!(
                    "log_file = \"{}\"\n\
                     log_level = \"info\"\n\
                     kernel = \"{}\"\n\
                     {initramfs_line}\
                     cmd_line = \"{}\"\n\
                     num_cpus = {}\n\
                     mem_size = \"{}\"\n\
                     {iommu_line}{blk_section}{net_section}",
                    log_path.display(),
                    spec.bzimage.display(),
                    spec.cmd_line,
                    spec.num_cpus,
                    spec.mem_size,
                );
                fs::write(&config_path, &full_config).expect("failed to write L0 Linux vm.toml");

                let (io_host, io_mod, core_host, core_mod) = match mode {
                    VmmMode::Cwasm => (
                        target_dir.join("vmm-io-host-cwasm"),
                        target_dir.join("vmm-io.cwasm"),
                        target_dir.join("vmm-core-host-cwasm"),
                        target_dir.join("vmm-core.cwasm"),
                    ),
                    VmmMode::Wasm => (
                        target_dir.join("vmm-io-host-wasm"),
                        target_dir.join("vmm-io.wasm"),
                        target_dir.join("vmm-core-host-wasm"),
                        target_dir.join("vmm-core.wasm"),
                    ),
                };

                let mut cmd = Command::new(&io_host);
                cmd.current_dir(spec.tmp.path())
                    .arg("-c")
                    .arg(&config_path)
                    .arg("-w")
                    .arg(&io_mod)
                    .arg("--core-host")
                    .arg(&core_host)
                    .arg("--core-wasm")
                    .arg(&core_mod)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .process_group(0);

                let mut child = cmd
                    .spawn()
                    .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", io_host.display()));
                let cin = child.stdin.take().expect("piped stdin");
                let cout = child.stdout.take().expect("piped stdout");
                let cerr = child.stderr.take().expect("piped stderr");
                (
                    child,
                    Box::new(cin),
                    Box::new(cout),
                    cerr,
                    format!("--- vm-l0.toml ---\n{full_config}"),
                )
            }
            L0Engine::Chv => {
                let chv_bin = find_chv_binary();
                let (pty_master, slave_fd) = open_raw_pty();
                let slave_dup = unsafe { libc::dup(slave_fd) };
                assert!(slave_dup >= 0, "dup(slave_fd) failed");
                let slave_in = unsafe { File::from_raw_fd(slave_fd) };
                let slave_out = unsafe { File::from_raw_fd(slave_dup) };
                let master_reader = pty_master.try_clone().expect("clone pty_master");

                let mut cmd = Command::new(&chv_bin);
                cmd.current_dir(spec.tmp.path())
                    .arg("--cpus")
                    .arg(format!("boot={},nested=on", spec.num_cpus))
                    .arg("--memory")
                    .arg(format!("size={},thp=on", spec.mem_size))
                    .arg("--console")
                    .arg("off")
                    .arg("--serial")
                    .arg("tty")
                    .arg("--log-file")
                    .arg(&log_path)
                    .arg("--kernel")
                    .arg(spec.bzimage);
                if let Some(initramfs) = spec.initramfs {
                    cmd.arg("--initramfs").arg(initramfs);
                }
                cmd.arg("--cmdline").arg(spec.cmd_line);

                let iommu_opt = if spec.iommu { "virtio" } else { "off" };
                if spec.chv_rng {
                    cmd.arg("--rng").arg(format!(
                        "src=/dev/urandom,iommu={iommu_opt},pci_device_id=4"
                    ));
                }
                if let Some(disk) = spec.disk_raw {
                    cmd.arg("--disk").arg(format!(
                        "path={},image_type=raw,iommu={iommu_opt},pci_device_id=2",
                        disk.display()
                    ));
                }
                if let Some(tap) = spec.tap_if_name {
                    cmd.arg("--net").arg(format!(
                        "tap={tap},mac=a4:a1:c2:00:00:01,iommu={iommu_opt},pci_device_id=3"
                    ));
                }

                let cmd_debug = format!("{cmd:?}");
                cmd.stdin(Stdio::from(slave_in))
                    .stdout(Stdio::from(slave_out))
                    .stderr(Stdio::piped())
                    .process_group(0);

                let mut child = cmd
                    .spawn()
                    .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", chv_bin.display()));
                let cerr = child.stderr.take().expect("piped stderr");
                (
                    child,
                    Box::new(pty_master),
                    Box::new(master_reader),
                    cerr,
                    format!("--- chv command ---\n{cmd_debug}"),
                )
            }
        };

        let guard = ProcessGroupGuard::new(child);
        let state = Arc::new((
            Mutex::new(SerialCapture {
                buf: Vec::with_capacity(65536),
                eof: false,
            }),
            Condvar::new(),
        ));
        let state_reader = Arc::clone(&state);
        let stdout_handle = thread::spawn(move || {
            let mut chunk = [0u8; 512];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().eof = true;
                        cvar.notify_all();
                        break;
                    }
                    Ok(n) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().buf.extend_from_slice(&chunk[..n]);
                        cvar.notify_all();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let (lock, cvar) = &*state_reader;
                        lock.lock().unwrap().eof = true;
                        cvar.notify_all();
                        break;
                    }
                }
            }
        });
        let stderr_handle = thread::spawn(move || {
            let mut out = Vec::new();
            let _ = stderr.read_to_end(&mut out);
            out
        });

        Self {
            engine: spec.engine,
            desc,
            log_path,
            guard,
            stdin,
            state,
            stdout_handle,
            stderr_handle,
        }
    }
}

/// Boots `cloud-hypervisor-static` (with `virtio-iommu` & `nested=on`) and waits for the
/// guest to shut itself down autonomously via ACPI S5, returning the captured serial output.
pub fn boot_chv_until_autonomous_exit(
    test_name: &str,
    tmp: &TempTestDir,
    num_cpus: u32,
    mem_size: &str,
    pvh_kernel: &Path,
    initramfs: &Path,
    cmd_line: &str,
    timeout: Duration,
) -> String {
    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: L0Engine::Chv,
        tmp,
        num_cpus,
        mem_size,
        pvh_kernel,
        initramfs,
        cmd_line,
        iommu: true,
        disk_raw: None,
        tap_if_name: None,
    });
    let deadline = Instant::now() + timeout;
    let exit_status = loop {
        match sess.guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                sess.guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= deadline => break None,
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    let Some(status) = exit_status else {
        sess.fail(
            test_name,
            "cwasm",
            format!("CHV VM did not shut down autonomously within {timeout:?}"),
        );
    };
    if !status.success() {
        sess.fail(
            test_name,
            "cwasm",
            format!("CHV VM exited with non-zero status: {status}"),
        );
    }
    drop(sess.stdin);
    let _ = sess.stdout_handle.join();
    let _ = sess.stderr_handle.join();
    let serial = sess.state.0.lock().unwrap().buf.clone();
    String::from_utf8_lossy(&serial).into_owned()
}

fn wait_for_motor_rush_from(
    state: &(Mutex<SerialCapture>, Condvar),
    start_offset: usize,
    timeout: Duration,
) -> Option<usize> {
    const NEEDLES: &[&[u8]] = &[b"Starting /user/bin/rush", b"Starting /system/bin/rush"];
    let deadline = Instant::now() + timeout;
    let (lock, cvar) = state;
    let mut cap = lock.lock().unwrap();
    loop {
        if cap.buf.len() > start_offset {
            let slice = &cap.buf[start_offset..];
            for needle in NEEDLES {
                if let Some(rel) = slice.windows(needle.len()).position(|w| w == *needle) {
                    return Some(start_offset + rel + needle.len());
                }
            }
        }
        if cap.eof {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let (next_cap, _) = cvar.wait_timeout(cap, deadline - now).unwrap();
        cap = next_cap;
    }
}

fn wait_for_serial_from(
    state: &(Mutex<SerialCapture>, Condvar),
    start_offset: usize,
    needle: &[u8],
    timeout: Duration,
) -> Option<usize> {
    let deadline = Instant::now() + timeout;
    let (lock, cvar) = state;
    let mut cap = lock.lock().unwrap();
    loop {
        if cap.buf.len() > start_offset
            && let Some(rel) = cap.buf[start_offset..]
                .windows(needle.len())
                .position(|w| w == needle)
        {
            return Some(start_offset + rel + needle.len());
        }
        if cap.eof {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let (next_cap, _) = cvar.wait_timeout(cap, deadline - now).unwrap();
        cap = next_cap;
    }
}

fn build_l2_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    let proxy = format!(
        "ssh -F /dev/null -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
         -o ConnectTimeout=5 -i {} -W %h:%p -p 2222 motor@192.168.4.2",
        key_path.display()
    );
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy}"))
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("2222")
        .arg("motor@192.168.5.2")
        .arg(remote_cmd);
    cmd
}

/// Boots L1 full Motor OS (`tests/kloader` + stock `initrd` + staged `l1-motor-os.raw`),
/// launches `motor-io-host-{cwasm,wasm}` inside L1 to boot SMP full Motor OS in L2 with
/// `virtio-blk`, `rush` shell, `virtio-net` (`IpDevice` `192.168.5.1/24`), and `russhd`,
/// verifies ICMP + SSH (when `moto-tap` is active) or console `rush` commands, and verifies
/// clean L2 -> L1 -> L0 teardown.
pub fn boot_nested_full_motor_os(mode: VmmMode, tmp: &TempTestDir, has_host_tap: bool) {
    boot_nested_full_motor_os_with_l0(L0Engine::Wasm(mode), mode, tmp, has_host_tap);
}

pub fn boot_nested_full_motor_os_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
    has_host_tap: bool,
) {
    let _ = ensure_vmm_artifacts();
    let nested = ensure_nested_motor_os_artifacts();

    let l1_disk = tmp.path().join("l1-motor-os.raw");
    copy_sparse_raw(&nested.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&nested.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-cwasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.cwasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
        VmmMode::Wasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-wasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.wasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
    };

    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        pvh_kernel: &nested.l1_kloader,
        initramfs: &nested.l1_initrd,
        cmd_line: "system-tty",
        iommu: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: has_host_tap.then_some("moto-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_motor_rush_from(&state, 0, Duration::from_secs(25)) else {
        sess.fail(
            "nested_motor_os",
            mode.as_str(),
            "L1 Motor OS did not boot to rush within 25s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if !boot_txt.contains("vmm::virtio_iommu: active at ") {
            sess.fail(
                "nested_motor_os",
                mode.as_str(),
                "L1 kernel did not activate virtio-iommu during boot",
            );
        }
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_motor_rush_from(&state, cursor, Duration::from_secs(45)) else {
        sess.fail(
            "nested_motor_os",
            mode.as_str(),
            "L2 nested full Motor OS did not boot to rush within 45s",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"ping -c 2 192.168.5.1\r")
        .expect("failed to send ping command to L2 console");
    sess.stdin.flush().expect("failed to flush L2 ping command");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"bytes from 192.168.5.1",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "nested_motor_os",
            mode.as_str(),
            "L2 failed to receive ICMP echo reply from L1 IpDevice (192.168.5.1)",
        );
    };
    cursor = next_pos;

    if has_host_tap {
        let ssh_deadline = Instant::now() + Duration::from_secs(20);
        let mut last_err = String::new();
        let mut ssh_stdout = None;
        while Instant::now() < ssh_deadline {
            match build_l2_ssh_command(&key_copy, "echo L2_SSH_OK_$(uname -s)_$(nproc)").output() {
                Ok(out) if out.status.success() => {
                    ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                    break;
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            thread::sleep(Duration::from_millis(400));
        }

        let Some(ssh_out) = ssh_stdout else {
            sess.fail(
                "nested_motor_os",
                mode.as_str(),
                format!("SSH into L2 russhd (192.168.5.2:2222 via L1 192.168.4.2:2222) failed: {last_err}"),
            );
        };
        if !ssh_out.contains("L2_SSH_OK_Motor OS_2") {
            sess.fail(
                "nested_motor_os",
                mode.as_str(),
                format!("unexpected L2 SSH command output: {ssh_out:?}"),
            );
        }

        let _ = build_l2_ssh_command(&key_copy, "shutdown").status();
        let Some(next_pos) =
            wait_for_serial_from(&state, cursor, b"vm_exit: bye.", Duration::from_secs(15))
        else {
            sess.fail(
                "nested_motor_os",
                mode.as_str(),
                "L2 did not emit 'vm_exit: bye.' after SSH shutdown",
            );
        };
        cursor = next_pos;
    } else {
        sess.stdin
            .write_all(b"echo L2_RUSH_OK_$(uname -s)_$(nproc)\r")
            .expect("failed to send echo to L2 rush");
        sess.stdin.flush().expect("failed to flush L2 rush");
        let Some(next_pos) = wait_for_serial_from(
            &state,
            cursor,
            b"L2_RUSH_OK_Motor OS_2",
            Duration::from_secs(15),
        ) else {
            sess.fail(
                "nested_motor_os",
                mode.as_str(),
                "L2 rush echo check failed in no-host-TAP mode",
            );
        };
        cursor = next_pos;

        sess.stdin
            .write_all(b"\x02q")
            .expect("failed to send Ctrl-b q to L2");
        sess.stdin.flush().expect("failed to flush Ctrl-b q");
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L1_RESUMED_AFTER_L2_OK\r")
        .expect("failed to send post-L2 check to L1 rush");
    sess.stdin.flush().expect("failed to flush L1 rush");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RESUMED_AFTER_L2_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "nested_motor_os",
            mode.as_str(),
            "L1 rush shell did not resume cleanly after L2 teardown",
        );
    }

    sess.finish_from_l1_rush("nested_motor_os", mode.as_str());
}

pub fn boot_nested_linux_initrd(mode: VmmMode, tmp: &TempTestDir) {
    boot_nested_linux_initrd_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

pub fn boot_nested_linux_initrd_with_l0(l0: L0Engine, mode: VmmMode, tmp: &TempTestDir) {
    let _ = ensure_vmm_artifacts();
    let nested = ensure_nested_linux_initrd_artifacts();

    let l1_disk = tmp.path().join("l1-linux-initrd.raw");
    copy_sparse_raw(&nested.l1_template_raw, &l1_disk);

    let l1_launch = match mode {
        VmmMode::Cwasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-cwasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.cwasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
        VmmMode::Wasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-wasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.wasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
    };

    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        pvh_kernel: &nested.l1_kloader,
        initramfs: &nested.l1_initrd,
        cmd_line: "system-tty",
        iommu: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: None,
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_motor_rush_from(&state, 0, Duration::from_secs(25)) else {
        sess.fail(
            "nested_linux_initrd",
            mode.as_str(),
            "L1 Motor OS did not boot to rush within 25s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if !boot_txt.contains("vmm::virtio_iommu: active at ") {
            sess.fail(
                "nested_linux_initrd",
                mode.as_str(),
                "L1 kernel did not activate virtio-iommu during boot",
            );
        }
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 Linux launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"BusyBox initramfs booted successfully in WASM VMM!",
        Duration::from_secs(45),
    ) else {
        sess.fail(
            "nested_linux_initrd",
            mode.as_str(),
            "L2 Linux 6.14 + initramfs did not reach BusyBox banner within 45s",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L2_LINUX_OK_$(uname -s)_$(nproc)\n")
        .expect("failed to send command to L2 BusyBox shell");
    sess.stdin.flush().expect("failed to flush L2 BusyBox command");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L2_LINUX_OK_Linux_2",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "nested_linux_initrd",
            mode.as_str(),
            "L2 BusyBox shell command over ttyS0 (COM1 IRQ 4) failed",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(b"poweroff -f\n")
        .expect("failed to send poweroff -f to L2 BusyBox shell");
    sess.stdin.flush().expect("failed to flush poweroff -f");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"reboot: Power down",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "nested_linux_initrd",
            mode.as_str(),
            "L2 Linux did not emit 'reboot: Power down' on poweroff -f",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L1_RESUMED_AFTER_LINUX_OK\r")
        .expect("failed to send post-L2 check to L1 rush");
    sess.stdin.flush().expect("failed to flush L1 rush");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RESUMED_AFTER_LINUX_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "nested_linux_initrd",
            mode.as_str(),
            "L1 rush shell did not resume cleanly after L2 Linux ACPI S5 shutdown",
        );
    }

    sess.finish_from_l1_rush("nested_linux_initrd", mode.as_str());
}

fn build_l2_alpine_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    let proxy = format!(
        "ssh -F /dev/null -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
         -o ConnectTimeout=5 -i {} -W %h:%p -p 2222 motor@192.168.4.2",
        key_path.display()
    );
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy}"))
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("22")
        .arg("root@192.168.8.2")
        .arg(remote_cmd);
    cmd
}

/// Boots L1 full Motor OS (`1536M` RAM + `tests/kloader` + resized `2G` `l1-alpine.raw`),
/// launches `motor-io-host-{cwasm,wasm}` inside L1 to boot SMP full Alpine Linux (`bzImage` 6.14
/// + `alpine.raw` over `virtio-blk` + `IpDevice` `vmm0:192.168.8.1/24` over `virtio-net`),
/// verifies `alpine-vm login:` on `ttyS0`, verifies ICMP (`ping -c 2 192.168.8.1`) + OpenSSH
/// (`root@192.168.8.2:22` via L1 `russhd`) + clean `poweroff` (`ACPI S5`), and confirms clean
/// L2 -> L1 `rush` -> L0 teardown.
pub fn boot_nested_full_alpine(mode: VmmMode, tmp: &TempTestDir, has_host_tap: bool) {
    boot_nested_full_alpine_with_l0(L0Engine::Wasm(mode), mode, tmp, has_host_tap);
}

pub fn boot_nested_full_alpine_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
    has_host_tap: bool,
) {
    let _ = ensure_vmm_artifacts();
    let nested = ensure_nested_alpine_artifacts();

    let l1_disk = tmp.path().join("l1-alpine.raw");
    copy_sparse_raw(&nested.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&nested.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-cwasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.cwasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
        VmmMode::Wasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-wasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.wasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
    };

    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        pvh_kernel: &nested.l1_kloader,
        initramfs: &nested.l1_initrd,
        cmd_line: "system-tty",
        iommu: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: has_host_tap.then_some("moto-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_motor_rush_from(&state, 0, Duration::from_secs(25)) else {
        sess.fail(
            "nested_alpine",
            mode.as_str(),
            "L1 Motor OS did not boot to rush within 25s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if !boot_txt.contains("vmm::virtio_iommu: active at ") {
            sess.fail(
                "nested_alpine",
                mode.as_str(),
                "L1 kernel did not activate virtio-iommu during boot",
            );
        }
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 Alpine launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "nested_alpine",
            mode.as_str(),
            "L2 nested full Alpine Linux did not reach 'alpine-vm login:' within 60s",
        );
    };
    cursor = next_pos;

    if has_host_tap {
        let ssh_deadline = Instant::now() + Duration::from_secs(25);
        let mut last_err = String::new();
        let mut ssh_stdout = None;
        let verify_cmd = "ping -c 2 192.168.8.1 && echo L2_ALPINE_SSH_OK_$(uname -s)_$(nproc)";
        while Instant::now() < ssh_deadline {
            match build_l2_alpine_ssh_command(&key_copy, verify_cmd).output() {
                Ok(out) if out.status.success() => {
                    ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                    break;
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            thread::sleep(Duration::from_millis(400));
        }

        let Some(ssh_out) = ssh_stdout else {
            sess.fail(
                "nested_alpine",
                mode.as_str(),
                format!("SSH into L2 Alpine sshd (root@192.168.8.2:22 via L1 192.168.4.2:2222) failed: {last_err}"),
            );
        };
        if !ssh_out.contains("bytes from 192.168.8.1")
            || !ssh_out.contains("L2_ALPINE_SSH_OK_Linux_2")
        {
            sess.fail(
                "nested_alpine",
                mode.as_str(),
                format!("unexpected L2 Alpine SSH/ping output: {ssh_out:?}"),
            );
        };

        let _ = build_l2_alpine_ssh_command(&key_copy, "poweroff").status();
        let Some(next_pos) = wait_for_serial_from(
            &state,
            cursor,
            b"reboot: Power down",
            Duration::from_secs(20),
        ) else {
            sess.fail(
                "nested_alpine",
                mode.as_str(),
                "L2 Alpine did not emit 'reboot: Power down' after SSH poweroff",
            );
        };
        cursor = next_pos;
    } else {
        sess.stdin
            .write_all(b"\x02q")
            .expect("failed to send Ctrl-b q to L2 Alpine");
        sess.stdin.flush().expect("failed to flush Ctrl-b q");
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L1_RESUMED_AFTER_ALPINE_OK\r")
        .expect("failed to send post-L2 check to L1 rush");
    sess.stdin.flush().expect("failed to flush L1 rush");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RESUMED_AFTER_ALPINE_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "nested_alpine",
            mode.as_str(),
            "L1 rush shell did not resume cleanly after L2 Alpine teardown",
        );
    }

    sess.finish_from_l1_rush("nested_alpine", mode.as_str());
}

#[derive(Debug, Clone)]
pub struct PassthroughNetAlpineArtifacts {
    pub l1_kloader: PathBuf,
    pub l1_initrd: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_passthrough_net_alpine_artifacts() -> PassthroughNetAlpineArtifacts {
    let guest = ensure_test_guest_artifacts();
    let motor_out = ensure_motor_io_host_artifacts();
    let moto_dir = motor_os_release_dir();
    let l1_initrd = moto_dir.join("initrd");
    let ssh_key = moto_dir.join("test.key");
    let l1_template_raw = motor_out.join("l1-passthrough-net-alpine-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_initrd, "Motor OS initrd");
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&l1_template_raw, "l1-passthrough-net-alpine-template.raw");
        return PassthroughNetAlpineArtifacts {
            l1_kloader: guest.kloader.clone(),
            l1_initrd,
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let bzimage = blobs.join("bzImage");
    let src_alpine = blobs.join("alpine.raw");

    for required in [&imager, &qcow2, &l1_initrd, &ssh_key, &bzimage, &src_alpine] {
        assert!(
            required.is_file(),
            "missing required passthrough-net Alpine artifact '{}'",
            required.display()
        );
    }

    let stage_dir = motor_out.join("passthrough-net-alpine-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/motor/passthrough-net-alpine-stage");

    let l2_alpine = stage_dir.join("alpine.raw");
    copy_sparse_raw(&src_alpine, &l2_alpine);
    inject_ssh_pubkey_into_alpine_raw(&l2_alpine, &ssh_key, &stage_dir);

    let l1_template_raw = motor_out.join("l1-passthrough-net-alpine-template.raw");
    let _ = fs::remove_file(&l1_template_raw);
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l1_template_raw.to_str().unwrap(),
            "--size",
            "2G",
        ],
    );

    // L1 has zero network devices in Topology A (00:03.0 is passed through to L2),
    // so start only `sys-tty` and `strobe` in L1.
    let l1_init_cfg = stage_dir.join("l1-sys-init.cfg");
    fs::write(
        &l1_init_cfg,
        "tty:/system/services/sys-tty\n\
         strobe:/system/services/strobe\n",
    )
    .expect("failed to write l1-sys-init.cfg");
    run_imager(
        &imager,
        &[
            "put",
            l1_template_raw.to_str().unwrap(),
            l1_init_cfg.to_str().unwrap(),
            "/system/cfg/sys-init.cfg",
        ],
    );
    run_imager(
        &imager,
        &[
            "mkdir",
            "--mode",
            "rwxrwxr-x",
            l1_template_raw.to_str().unwrap(),
            "/user/vm",
        ],
    );

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/user/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/user/vm/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         pci = [\"00:03.0\"]\n\
         blk = [\"/user/vm/alpine.raw\"]\n",
    )
    .expect("failed to write vm-l2.toml for passthrough-net Alpine");

    for (src, dst, mode) in [
        (
            motor_out.join("motor-io-host-cwasm"),
            "/user/vm/motor-io-host-cwasm",
            None,
        ),
        (
            motor_out.join("motor-io-host-wasm"),
            "/user/vm/motor-io-host-wasm",
            None,
        ),
        (motor_out.join("vmm-core.cwasm"), "/user/vm/vmm-core.cwasm", None),
        (motor_out.join("vmm-io.cwasm"), "/user/vm/vmm-io.cwasm", None),
        (motor_out.join("vmm-io.wasm"), "/user/vm/vmm-io.wasm", None),
        (bzimage, "/user/vm/bzImage", None),
        (l2_alpine, "/user/vm/alpine.raw", Some("rw-rw-r--")),
        (vm_l2_toml, "/user/vm/vm-l2.toml", None),
    ] {
        let l1_s = l1_template_raw.to_str().unwrap();
        let src_s = src.to_str().unwrap();
        if let Some(m) = mode {
            run_imager(&imager, &["put", "--mode", m, l1_s, src_s, dst]);
        } else {
            run_imager(&imager, &["put", l1_s, src_s, dst]);
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);

    PassthroughNetAlpineArtifacts {
        l1_kloader: guest.kloader.clone(),
        l1_initrd,
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_passthrough_net_alpine_artifacts() -> &'static PassthroughNetAlpineArtifacts {
    static PT_NET_ALPINE: OnceLock<PassthroughNetAlpineArtifacts> = OnceLock::new();
    PT_NET_ALPINE.get_or_init(build_passthrough_net_alpine_artifacts)
}

pub fn build_direct_alpine_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("ProxyCommand=none")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("22")
        .arg("root@192.168.8.2")
        .arg(remote_cmd);
    cmd
}

/// Topology A: Boots L1 full Motor OS with `pci_passthrough=00:03.0` while L0 attaches
/// `puff-tap` (`192.168.8.1/24`) at `00:03.0` behind `virtio-iommu`.
/// Verifies that L1 `sys-io` sees **zero** network devices, launches L2 Alpine Linux with
/// `pci = ["00:03.0"]`, connects **directly** from L0 to L2 (`root@192.168.8.2:22`,
/// `ProxyCommand=none`) over the passed-through `virtio-net` device, verifies ICMP + SSH +
/// `poweroff`, and verifies clean L2 -> L1 `rush` -> L0 teardown.
pub fn boot_passthrough_net_alpine(mode: VmmMode, tmp: &TempTestDir) {
    boot_passthrough_net_alpine_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

pub fn boot_passthrough_net_alpine_with_l0(l0: L0Engine, mode: VmmMode, tmp: &TempTestDir) {
    let _ = ensure_vmm_artifacts();
    let pt = ensure_passthrough_net_alpine_artifacts();

    let l1_disk = tmp.path().join("l1-pt-net-alpine.raw");
    copy_sparse_raw(&pt.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&pt.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-cwasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.cwasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
        VmmMode::Wasm => {
            "MOTOR_OS_CAPS=0x434c /user/vm/motor-io-host-wasm -c /user/vm/vm-l2.toml \
             -w /user/vm/vmm-io.wasm --core-wasm /user/vm/vmm-core.cwasm\r"
        }
    };

    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        pvh_kernel: &pt.l1_kloader,
        initramfs: &pt.l1_initrd,
        cmd_line: "system-tty pci_passthrough=00:03.0",
        iommu: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: Some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_motor_rush_from(&state, 0, Duration::from_secs(25)) else {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            "L1 Motor OS did not boot to rush within 25s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if !boot_txt.contains("vmm::pci_cfg: reserved passthrough PCI BDF 00:03.0") {
            sess.fail(
                "passthrough_net_alpine",
                mode.as_str(),
                "L1 kernel did not reserve passthrough PCI BDF 00:03.0",
            );
        }
        if !boot_txt.contains("vmm::virtio_iommu: active at ") {
            sess.fail(
                "passthrough_net_alpine",
                mode.as_str(),
                "L1 kernel did not activate virtio-iommu during boot",
            );
        }
        if !boot_txt.contains("Cannot find NET device") {
            sess.fail(
                "passthrough_net_alpine",
                mode.as_str(),
                "expected L1 sys-io to see zero NET devices when 00:03.0 is hidden for passthrough",
            );
        }
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 passthrough-net launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            "L2 Alpine Linux with passed-through 00:03.0 did not reach 'alpine-vm login:' within 60s",
        );
    };
    cursor = next_pos;

    let ssh_deadline = Instant::now() + Duration::from_secs(25);
    let mut last_err = String::new();
    let mut ssh_stdout = None;
    let verify_cmd = "ping -c 2 192.168.8.1 && echo L2_PASSTHROUGH_NET_OK_$(uname -s)_$(nproc)";
    while Instant::now() < ssh_deadline {
        match build_direct_alpine_ssh_command(&key_copy, verify_cmd).output() {
            Ok(out) if out.status.success() => {
                ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                break;
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }

    let Some(ssh_out) = ssh_stdout else {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            format!("direct L0 -> L2 SSH (root@192.168.8.2:22 over puff-tap, ProxyCommand=none) failed: {last_err}"),
        );
    };
    if !ssh_out.contains("bytes from 192.168.8.1")
        || !ssh_out.contains("L2_PASSTHROUGH_NET_OK_Linux_2")
    {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            format!("unexpected L2 direct SSH/ping output: {ssh_out:?}"),
        );
    }

    let _ = build_direct_alpine_ssh_command(&key_copy, "poweroff").status();
    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"reboot: Power down",
        Duration::from_secs(20),
    ) else {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            "L2 Alpine did not emit 'reboot: Power down' after direct SSH poweroff",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L1_RESUMED_AFTER_PT_NET_OK\r")
        .expect("failed to send post-L2 check to L1 rush");
    sess.stdin.flush().expect("failed to flush L1 rush");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RESUMED_AFTER_PT_NET_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "passthrough_net_alpine",
            mode.as_str(),
            "L1 rush shell did not resume cleanly after L2 passthrough-net teardown",
        );
    }

    sess.finish_from_l1_rush("passthrough_net_alpine", mode.as_str());
}

#[derive(Debug, Clone)]
pub struct PassthroughBlkAlpineArtifacts {
    pub l1_kloader: PathBuf,
    pub l1_passthrough_initrd: PathBuf,
    pub alpine_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_passthrough_blk_alpine_artifacts() -> PassthroughBlkAlpineArtifacts {
    let guest = ensure_test_guest_artifacts();
    let moto_dir = motor_os_release_dir();
    let ssh_key = moto_dir.join("test.key");
    let out_dir = guest.dir.join("passthrough-blk-alpine");
    let alpine_template_raw = out_dir.join("alpine-template.raw");
    let l1_passthrough_initrd = out_dir.join("initrd-passthrough-blk-alpine");

    if vmm_prebuilt() {
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&alpine_template_raw, "passthrough-blk alpine-template.raw");
        require_prebuilt_file(&l1_passthrough_initrd, "initrd-passthrough-blk-alpine");
        return PassthroughBlkAlpineArtifacts {
            l1_kloader: guest.kloader.clone(),
            l1_passthrough_initrd,
            alpine_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let bzimage = blobs.join("bzImage");
    let src_alpine = blobs.join("alpine.raw");

    for required in [&ssh_key, &bzimage, &src_alpine] {
        assert!(
            required.is_file(),
            "missing required passthrough-blk Alpine artifact '{}'",
            required.display()
        );
    }

    let out_dir = guest.dir.join("passthrough-blk-alpine");
    let stage_dir = out_dir.join("stage");
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/test-guest/passthrough-blk-alpine/stage");

    let alpine_template_raw = out_dir.join("alpine-template.raw");
    copy_sparse_raw(&src_alpine, &alpine_template_raw);
    inject_ssh_pubkey_into_alpine_raw(&alpine_template_raw, &ssh_key, &stage_dir);
    let _ = fs::remove_dir_all(&stage_dir);

    let vm_l2_toml = "\
kernel = \"bzImage\"\n\
cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
num_cpus = 2\n\
mem_size = \"256M\"\n\
pci = [\"00:02.0\", \"00:03.0\"]\n";

    let test_init_bytes =
        fs::read(&guest.test_init).expect("failed to read stripped test-init ELF");
    let cwasm_bytes = fs::read(&guest.vmm_core_motor_cwasm)
        .expect("failed to read vmm-core-motor.cwasm");
    let bzimage_bytes = fs::read(&bzimage).expect("failed to read Linux bzImage");

    let packed = pack_passthrough_initrd(
        &test_init_bytes,
        vm_l2_toml.as_bytes(),
        &cwasm_bytes,
        &bzimage_bytes,
        &[],
    );
    let l1_passthrough_initrd = out_dir.join("initrd-passthrough-blk-alpine");
    fs::write(&l1_passthrough_initrd, &packed)
        .expect("failed to write initrd-passthrough-blk-alpine");

    PassthroughBlkAlpineArtifacts {
        l1_kloader: guest.kloader.clone(),
        l1_passthrough_initrd,
        alpine_template_raw,
        ssh_key,
    }
}

pub fn ensure_passthrough_blk_alpine_artifacts() -> &'static PassthroughBlkAlpineArtifacts {
    static PT_BLK_ALPINE: OnceLock<PassthroughBlkAlpineArtifacts> = OnceLock::new();
    PT_BLK_ALPINE.get_or_init(build_passthrough_blk_alpine_artifacts)
}

/// Topology B: Boots diskless (`initrd-only`) L1 Motor OS with
/// `pci_passthrough=00:02.0,00:03.0` while L0 attaches `alpine.raw` (`virtio-blk` `00:02.0`)
/// and `puff-tap` (`virtio-net` `00:03.0`) behind `virtio-iommu`.
/// L1's lean PID 2 (`test-init` + `InitrdBundle`) drives Ring-0 `vmm-core-motor.cwasm`
/// directly with zero Ring-3 Wasmtime or `vmm-io`, passing both PCI endpoints straight
/// through to L2 Alpine Linux. Verifies bidirectional serial console, direct L0 -> L2 SSH,
/// rootfs `/dev/vda3`, ICMP ping, and autonomous L2 -> L1 -> L0 ACPI S5 shutdown!
pub fn boot_passthrough_blk_alpine(mode: VmmMode, tmp: &TempTestDir) {
    boot_passthrough_blk_alpine_with_l0(L0Engine::Wasm(mode), "cwasm", tmp);
}

pub fn boot_passthrough_blk_alpine_with_l0(l0: L0Engine, l1_label: &str, tmp: &TempTestDir) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let pt = ensure_passthrough_blk_alpine_artifacts();

    let scratch_alpine = tmp.path().join("alpine.raw");
    copy_sparse_raw(&pt.alpine_template_raw, &scratch_alpine);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&pt.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let mut sess = L0Session::spawn(&L0LaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "768M",
        pvh_kernel: &pt.l1_kloader,
        initramfs: &pt.l1_passthrough_initrd,
        cmd_line: "vmm-passthrough pci_passthrough=00:02.0,00:03.0",
        iommu: true,
        disk_raw: Some(&scratch_alpine),
        tap_if_name: Some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            "L2 Alpine Linux booting from passed-through 00:02.0 + 00:03.0 did not reach 'alpine-vm login:' within 60s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        for expected in [
            "vmm::pci_cfg: reserved passthrough PCI BDF 00:02.0",
            "vmm::pci_cfg: reserved passthrough PCI BDF 00:03.0",
            "vmm::virtio_iommu: active at ",
            "vmm-passthrough: starting L2 VM (cpus=2, mem_mib=256, pci_devs=2)",
            "vmm::pci_host: attached 00:02.0",
            "vmm::pci_host: attached 00:03.0",
        ] {
            if !boot_txt.contains(expected) {
                sess.fail(
                    "passthrough_blk_alpine",
                    l1_label,
                    format!("missing expected L1 Topology B boot marker {expected:?}"),
                );
            }
        }
    }

    let ssh_deadline = Instant::now() + Duration::from_secs(25);
    let mut last_err = String::new();
    let mut ssh_stdout = None;
    let verify_cmd = "ping -c 2 192.168.8.1 && test -b /dev/vda3 && df -T / && echo L2_PASSTHROUGH_BLK_OK_$(uname -s)_$(nproc)";
    while Instant::now() < ssh_deadline {
        match build_direct_alpine_ssh_command(&key_copy, verify_cmd).output() {
            Ok(out) if out.status.success() => {
                ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                break;
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }

    let Some(ssh_out) = ssh_stdout else {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            format!("direct L0 -> L2 SSH (root@192.168.8.2:22 over passed-through 00:03.0) failed: {last_err}"),
        );
    };
    if !ssh_out.contains("bytes from 192.168.8.1")
        || !ssh_out.contains("ext4")
        || !ssh_out.contains("L2_PASSTHROUGH_BLK_OK_Linux_2")
    {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            format!("unexpected L2 direct SSH/df/ping output: {ssh_out:?}"),
        );
    }

    // Also verify interactive COM1 RX forwarding (`L0 -> L1 PID 2 -> L2 ttyS0`) before poweroff!
    sess.stdin
        .write_all(b"\r")
        .expect("failed to send CR over COM1 to L2 ttyS0");
    sess.stdin.flush().expect("failed to flush CR over COM1");
    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(10),
    ) else {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            "interactive COM1 RX forwarding (L0 -> L1 PID 2 -> L2 ttyS0) did not echo login prompt",
        );
    };
    cursor = next_pos;

    // Power off L2 over direct SSH; verify autonomous L2 -> L1 -> L0 ACPI S5 shutdown!
    let _ = build_direct_alpine_ssh_command(&key_copy, "poweroff").status();
    if wait_for_serial_from(&state, cursor, b"reboot: Power down", Duration::from_secs(20))
        .is_none()
    {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            "L2 Alpine did not emit 'reboot: Power down' after direct SSH poweroff",
        );
    }

    let shutdown_deadline = Instant::now() + Duration::from_secs(15);
    let exit_status = loop {
        match sess.guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                sess.guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= shutdown_deadline => break None,
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let Some(status) = exit_status else {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            "L1/L0 did not shut down autonomously within 15s after L2 poweroff",
        );
    };
    if !status.success() {
        sess.fail(
            "passthrough_blk_alpine",
            l1_label,
            format!("L0 exited with non-zero status: {status}"),
        );
    }

    drop(sess.stdin);
    let _ = sess.stdout_handle.join();
    let _ = sess.stderr_handle.join();
    let serial_bytes = sess.state.0.lock().unwrap().buf.clone();
    let full_serial = String::from_utf8_lossy(&serial_bytes);
    assert!(
        full_serial.contains("vmm-passthrough: l2_shutdown=clean"),
        "missing L1 PID-2 clean teardown marker in serial output:\n{full_serial}"
    );
    assert!(
        full_serial.contains("vm_exit: bye."),
        "missing L1 kernel ACPI S5 exit marker in serial output:\n{full_serial}"
    );
}

/// Boots L1 Linux (`bzImage` from `.deps/linux-7.4`) with L0 `virtio-iommu` active (either
/// `wasm-vmm` or `cloud-hypervisor-static`), loads and unloads out-of-tree `airlock.ko`, and
/// verifies `/dev/airlock` both with `kvm` unloaded AND concurrently with `kvm.ko + kvm-amd.ko`.
pub fn boot_airlock_linux_test_guest_with_l0(
    l0_engine: L0Engine,
    l1_io_mode: VmmMode,
    tmp: &TempTestDir,
) {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let guest = ensure_test_guest_artifacts();
    let blobs = linux_blobs_dir();
    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let irqbypass_ko = fs::read(&airlock.irqbypass_ko).expect("failed to read irqbypass.ko");
    let kvm_ko = fs::read(&airlock.kvm_ko).expect("failed to read kvm.ko");
    let kvm_amd_ko = fs::read(&airlock.kvm_amd_ko).expect("failed to read kvm-amd.ko");
    let kvm_intel_ko = fs::read(&airlock.kvm_intel_ko).expect("failed to read kvm-intel.ko");
    let ioctl_check = fs::read(&airlock.ioctl_check).expect("failed to read airlock-ioctl-check");

    let (io_host_bin_name, io_mod_name) = match l1_io_mode {
        VmmMode::Cwasm => ("vmm-io-host-cwasm", "vmm-io.cwasm"),
        VmmMode::Wasm => ("vmm-io-host-wasm", "vmm-io.wasm"),
    };
    let io_host_bin = fs::read(vmm_dir.join(io_host_bin_name))
        .unwrap_or_else(|e| panic!("failed to read {io_host_bin_name}: {e}"));
    let io_mod_bytes =
        fs::read(vmm_dir.join(io_mod_name)).unwrap_or_else(|e| panic!("failed to read {io_mod_name}: {e}"));
    let core_motor_cwasm = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");
    let kloader_bytes = fs::read(&guest.kloader).expect("failed to read test-guest kloader");
    let l2_initrd_bytes =
        fs::read(&guest.initrd).expect("failed to read initrd-test-guest");

    let vm_solo_toml = b"log_file = \"/tmp/vmm-l2-solo.log\"\n\
log_level = \"info\"\n\
pvh = \"/opt/airlock/kloader\"\n\
initramfs = \"/opt/airlock/initrd-test-guest\"\n\
cmd_line = \"test-guest-airlock-solo\"\n\
num_cpus = 2\n\
mem_size = \"128M\"\n\
blk = []\n";

    let vm_coexist_toml = b"log_file = \"/tmp/vmm-l2-coexist.log\"\n\
log_level = \"info\"\n\
pvh = \"/opt/airlock/kloader\"\n\
initramfs = \"/opt/airlock/initrd-test-guest\"\n\
cmd_line = \"test-guest-airlock-coexist\"\n\
num_cpus = 2\n\
mem_size = \"128M\"\n\
blk = []\n";

    let init_script = format!(
        "#!/bin/sh\n\
set -e\n\
mount -t proc proc /proc\n\
mount -t sysfs sysfs /sys\n\
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
mkdir -p /tmp\n\
mount -t tmpfs tmpfs /tmp\n\
echo \"L1_KERNEL_RELEASE=$(uname -r)\"\n\
dmesg | grep -E 'virtio_iommu|Adding to iommu group' | head -n 6 || true\n\
dmesg -n 4 2>/dev/null || true\n\
# 1. Boot SMP L2 test-guest on airlock.ko with ZERO KVM modules loaded (!kvm)\n\
insmod /lib/modules/airlock.ko\n\
/bin/airlock-ioctl-check\n\
/opt/airlock/{io_host_bin_name} --airlock -c /opt/airlock/vm-solo.toml < /dev/null\n\
echo \"AIRLOCK_SOLO_L2_OK\"\n\
rmmod airlock\n\
echo \"AIRLOCK_SOLO_UNLOAD_OK\"\n\
if grep -qw vmx /proc/cpuinfo; then
    KVM_ARCH_KO=kvm-intel.ko
    KVM_ARCH_MOD=kvm_intel
else
    KVM_ARCH_KO=kvm-amd.ko
    KVM_ARCH_MOD=kvm_amd
fi
# 2. Load airlock.ko FIRST, then load kvm + arch KVM and verify KVM_CREATE_VM succeeds\n\
insmod /lib/modules/airlock.ko\n\
insmod /lib/modules/irqbypass.ko\n\
insmod /lib/modules/kvm.ko\n\
insmod /lib/modules/\"$KVM_ARCH_KO\"\n\
/bin/airlock-ioctl-check --kvm-coexist\n\
rmmod airlock\n\
# 3. With kvm + arch KVM ALREADY loaded, load airlock.ko and boot SMP L2 test-guest concurrently\n\
insmod /lib/modules/airlock.ko\n\
/bin/airlock-ioctl-check --kvm-coexist\n\
/opt/airlock/{io_host_bin_name} --airlock -c /opt/airlock/vm-coexist.toml < /dev/null\n\
echo \"AIRLOCK_COEXIST_L2_OK\"\n\
rmmod airlock\n\
rmmod \"$KVM_ARCH_MOD\"\n\
rmmod kvm\n\
rmmod irqbypass\n\
dmesg | grep 'airlock:'\n\
dmesg -n 1 2>/dev/null || true\n\
echo \"AIRLOCK_L1_TEST_GUEST_ALL_OK\"\n\
poweroff -f\n"
    );

    let io_host_cpio_path = format!("opt/airlock/{io_host_bin_name}");
    let io_mod_cpio_path = format!("opt/airlock/{io_mod_name}");

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir {
                path: "lib",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "lib/modules",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt/airlock",
                mode: 0o755,
            },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "lib/modules/irqbypass.ko",
                mode: 0o644,
                data: &irqbypass_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm.ko",
                mode: 0o644,
                data: &kvm_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm-amd.ko",
                mode: 0o644,
                data: &kvm_amd_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm-intel.ko",
                mode: 0o644,
                data: &kvm_intel_ko,
            },
            CpioEntry::File {
                path: "bin/airlock-ioctl-check",
                mode: 0o755,
                data: &ioctl_check,
            },
            CpioEntry::File {
                path: &io_host_cpio_path,
                mode: 0o755,
                data: &io_host_bin,
            },
            CpioEntry::File {
                path: &io_mod_cpio_path,
                mode: 0o644,
                data: &io_mod_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/kloader",
                mode: 0o644,
                data: &kloader_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/initrd-test-guest",
                mode: 0o644,
                data: &l2_initrd_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vm-solo.toml",
                mode: 0o644,
                data: vm_solo_toml,
            },
            CpioEntry::File {
                path: "opt/airlock/vm-coexist.toml",
                mode: 0o644,
                data: vm_coexist_toml,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let initrd_path = tmp.path().join("initramfs-airlock-test-guest.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write overlay initramfs");

    let cmdline = "console=ttyS0 rdinit=/init";
    let serial = match l0_engine {
        L0Engine::Wasm(mode) => {
            let cfg = format!(
                "kernel = \"{}\"\n\
                 initramfs = \"{}\"\n\
                 cmd_line = \"{cmdline}\"\n\
                 num_cpus = 2\n\
                 mem_size = \"768M\"\n\
                 iommu = true\n\
                 blk = []\n",
                airlock.bzimage.display(),
                initrd_path.display(),
            );
            boot_until_autonomous_exit(
                "airlock_linux_test_guest",
                mode,
                tmp,
                &cfg,
                Duration::from_secs(60),
            )
        }
        L0Engine::Chv => boot_chv_until_autonomous_exit(
            "airlock_linux_test_guest_chv",
            tmp,
            2,
            "768M",
            &airlock.bzimage,
            &initrd_path,
            cmdline,
            Duration::from_secs(60),
        ),
    };

    assert!(
        !serial.contains("iommu_setup_default_domain"),
        "[airlock_linux_test_guest (l0={}, l1_io={})] unexpected VIOT/IOMMU default domain warning in serial output:\n{serial}",
        l0_engine.as_str(),
        l1_io_mode.as_str(),
    );
    assert!(
        serial.contains("(svm=1, npt=1,") || serial.contains("(vmx=1, ept=1,"),
        "[airlock_linux_test_guest (l0={}, l1_io={})] missing expected SVM/VMX hw-virt marker in serial output:\n{serial}",
        l0_engine.as_str(),
        l1_io_mode.as_str(),
    );
    for expected in [
        "virtio_iommu",
        "airlock: Rust Ring-0 core + #![no_std] Wasmtime ready ",
        "airlock: loaded (/dev/airlock ready,",
        "AIRLOCK_IOCTL_OK ver=1 caps=0x",
        "test-guest: ok | cpus=2",
        "cmd=\"test-guest-airlock-solo\"",
        "AIRLOCK_SOLO_L2_OK",
        "AIRLOCK_SOLO_UNLOAD_OK",
        "AIRLOCK_KVM_COEXIST_OK ver=1 caps=0x",
        "cmd=\"test-guest-airlock-coexist\"",
        "AIRLOCK_COEXIST_L2_OK",
        "AIRLOCK_L1_TEST_GUEST_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[airlock_linux_test_guest (l0={}, l1_io={})] missing expected marker {expected:?} in serial output:\n{serial}",
            l0_engine.as_str(),
            l1_io_mode.as_str(),
        );
    }
    let bye_count = serial.matches("vm_exit: bye.").count();
    assert!(
        bye_count >= 2,
        "[airlock_linux_test_guest (l0={}, l1_io={})] expected >= 2 L2 'vm_exit: bye.' markers, found {bye_count} in:\n{serial}",
        l0_engine.as_str(),
        l1_io_mode.as_str(),
    );
}

pub fn boot_airlock_linux_test_guest(mode: VmmMode, tmp: &TempTestDir) {
    boot_airlock_linux_test_guest_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

/// Comprehensive concurrent KVM + Airlock Stress & Coexistence verification on 2-vCPU L1:
///  1. Arbiter banner check (`x86/virt arbiter active, svm asids=[...]`)
///  2. Same-pCPU oversubscription torture (CPU 0: 4 KVM workers + 4 Airlock VMs) + migration pass
///  3. Dynamic `enable_virt_at_load=0` & cross-unload refcount safety (unload KVM under live Airlock,
///     unload Airlock under live KVM)
///  4. Solo vs Concurrent performance parity (`SOLO_MS` vs `COEXIST_MS`)
///  5. L1 `dmesg` hygiene check
pub fn boot_airlock_and_kvm_concurrent_with_l0(l0: L0Engine, tmp: &TempTestDir) {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let guest = ensure_test_guest_artifacts();
    let blobs = linux_blobs_dir();

    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let airlock_bzimage = fs::read(&airlock.bzimage).expect("failed to read airlock bzImage");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let irqbypass_ko = fs::read(&airlock.irqbypass_ko).expect("failed to read irqbypass.ko");
    let kvm_ko = fs::read(&airlock.kvm_ko).expect("failed to read kvm.ko");
    let kvm_amd_ko = fs::read(&airlock.kvm_amd_ko).expect("failed to read kvm-amd.ko");
    let kvm_intel_ko = fs::read(&airlock.kvm_intel_ko).expect("failed to read kvm-intel.ko");
    let ioctl_check = fs::read(&airlock.ioctl_check).expect("failed to read airlock-ioctl-check");
    let io_host_bin =
        fs::read(vmm_dir.join("vmm-io-host-cwasm")).expect("failed to read vmm-io-host-cwasm");
    let io_mod_bytes = fs::read(vmm_dir.join("vmm-io.cwasm")).expect("failed to read vmm-io.cwasm");
    let core_motor_cwasm =
        fs::read(vmm_dir.join("vmm-core-motor.cwasm")).expect("failed to read vmm-core-motor.cwasm");
    let kloader_bytes = fs::read(&guest.kloader).expect("failed to read test-guest kloader");
    let l2_initrd_bytes = fs::read(&guest.initrd).expect("failed to read initrd-test-guest");

    let init_script = "\
#!/bin/sh
set -e
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /tmp
mount -t tmpfs tmpfs /tmp
dmesg -n 4 2>/dev/null || true

if grep -qw vmx /proc/cpuinfo; then
    KVM_ARCH_KO=kvm-intel.ko
    KVM_ARCH_MOD=kvm_intel
else
    KVM_ARCH_KO=kvm-amd.ko
    KVM_ARCH_MOD=kvm_amd
fi

# 1. Arbiter banner check
insmod /lib/modules/irqbypass.ko
insmod /lib/modules/kvm.ko
insmod \"/lib/modules/$KVM_ARCH_KO\"
insmod /lib/modules/airlock.ko
dmesg | grep -E 'airlock: loaded .*x86/virt arbiter active, (svm asids=\\[[0-9]+\\.\\.[0-9]+\\]|vmx)'
/bin/airlock-ioctl-check --kvm-coexist
echo \"ARBITER_BANNER_OK\"

make_tg_toml() {
    cat > \"$1\" <<EOF
log_file = \"$2\"
log_level = \"info\"
pvh = \"/opt/airlock/kloader\"
initramfs = \"/opt/airlock/initrd-test-guest\"
cmd_line = \"$3\"
num_cpus = 2
mem_size = \"128M\"
blk = []
EOF
}

verify_tg_out() {
    out=\"$1\"
    cmd=\"$2\"
    grep -q \"test-guest: ok\" \"$out\" || { echo \"MISSING_OK $out\"; cat \"$out\"; exit 1; }
    grep -q \"cpus=2\" \"$out\" || { echo \"MISSING_CPUS $out\"; cat \"$out\"; exit 1; }
    grep -q \"cmd=\\\"${cmd}\\\"\" \"$out\" || { echo \"MISSING_CMD $out\"; cat \"$out\"; exit 1; }
    grep -q \"vm_exit: bye.\" \"$out\" || { echo \"MISSING_BYE $out\"; cat \"$out\"; exit 1; }
}

# 2A. Same-pCPU oversubscription torture on CPU 0 (4 KVM workers + 4 Airlock VMs concurrently)
rm -f /tmp/c0.done
: > /tmp/torture-c0.out
(
    runs=0
    while [ ! -f /tmp/c0.done ] || [ \"$runs\" -lt 1 ]; do
        /bin/airlock-ioctl-check --kvm-torture 400 4 0 >> /tmp/torture-c0.out 2>&1 || exit 1
        runs=$((runs + 1))
    done
) &
kvm_pid=$!
pids_c0=\"\"
for w in 1 2 3 4; do
    make_tg_toml \"/tmp/tg-c0-${w}.toml\" \"/tmp/tg-c0-${w}.log\" \"test-guest-c0-${w}\"
    taskset -c 0 /opt/airlock/vmm-io-host-cwasm --airlock -c \"/tmp/tg-c0-${w}.toml\" < /dev/null > \"/tmp/tg-c0-${w}.out\" 2>&1 &
    pids_c0=\"$pids_c0 $!\"
done
for p in $pids_c0; do
    wait \"$p\" || { echo \"AIRLOCK_C0_FAIL\"; cat /tmp/tg-c0-*.out /tmp/tg-c0-*.log 2>/dev/null || true; exit 1; }
done
touch /tmp/c0.done
wait \"$kvm_pid\" || { echo \"KVM_C0_FAIL\"; cat /tmp/torture-c0.out 2>/dev/null || true; exit 1; }
cat /tmp/torture-c0.out
grep -q \"KVM_TORTURE_OK workers=4 iters=400 cpu=0 rdtscp=1\" /tmp/torture-c0.out
for w in 1 2 3 4; do
    verify_tg_out \"/tmp/tg-c0-${w}.out\" \"test-guest-c0-${w}\"
done
echo \"CONCURRENT_CPU0_TORTURE_OK\"

# 2B. Cross-CPU migration torture across L1 CPUs 0,1
rm -f /tmp/mig.done
: > /tmp/torture-mig.out
(
    runs=0
    while [ ! -f /tmp/mig.done ] || [ \"$runs\" -lt 1 ]; do
        /bin/airlock-ioctl-check --kvm-torture 400 4 -1 >> /tmp/torture-mig.out 2>&1 || exit 1
        runs=$((runs + 1))
    done
) &
kvm_pid=$!
pids_mig=\"\"
for w in 1 2 3 4; do
    make_tg_toml \"/tmp/tg-mig-${w}.toml\" \"/tmp/tg-mig-${w}.log\" \"test-guest-mig-${w}\"
    /opt/airlock/vmm-io-host-cwasm --airlock -c \"/tmp/tg-mig-${w}.toml\" < /dev/null > \"/tmp/tg-mig-${w}.out\" 2>&1 &
    pids_mig=\"$pids_mig $!\"
done
for p in $pids_mig; do
    wait \"$p\" || { echo \"AIRLOCK_MIG_FAIL\"; cat /tmp/tg-mig-*.out /tmp/tg-mig-*.log 2>/dev/null || true; exit 1; }
done
touch /tmp/mig.done
wait \"$kvm_pid\" || { echo \"KVM_MIG_FAIL\"; cat /tmp/torture-mig.out 2>/dev/null || true; exit 1; }
cat /tmp/torture-mig.out
grep -q \"KVM_TORTURE_OK workers=4 iters=400 cpu=-1 rdtscp=1\" /tmp/torture-mig.out
for w in 1 2 3 4; do
    verify_tg_out \"/tmp/tg-mig-${w}.out\" \"test-guest-mig-${w}\"
done
echo \"CONCURRENT_MIGRATION_TORTURE_OK\"

# 3. Dynamic enable_virt_at_load=0 & cross-unload refcount safety
rmmod airlock
rmmod \"$KVM_ARCH_MOD\"
rmmod kvm
insmod /lib/modules/kvm.ko enable_virt_at_load=0
insmod \"/lib/modules/$KVM_ARCH_KO\"
insmod /lib/modules/airlock.ko

cat > /tmp/vm-l2.toml <<EOF
log_file = \"/tmp/vmm-l2.log\"
log_level = \"info\"
kernel = \"/opt/airlock/bzImage\"
initramfs = \"/opt/airlock/initramfs.cpio.gz\"
cmd_line = \"console=ttyS0 rdinit=/init quiet\"
num_cpus = 2
mem_size = \"192M\"
blk = []
EOF

mkfifo /tmp/vm-l2.in
exec 3<>/tmp/vm-l2.in
/opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/vm-l2.toml <&3 > /tmp/vm-l2.out 2>&1 &
l2_pid=$!

ready=0
i=0
while [ \"$i\" -lt 450 ]; do
    if grep -q \"BusyBox initramfs booted successfully in WASM VMM!\" /tmp/vm-l2.out 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 \"$l2_pid\" 2>/dev/null; then
        echo \"EARLY_EXIT_L2_AIRLOCK\"
        cat /tmp/vm-l2.out /tmp/vmm-l2.log 2>/dev/null || true
        exit 1
    fi
    usleep 100000
    i=$((i + 1))
done
[ \"$ready\" -eq 1 ] || { echo \"TIMEOUT_L2_AIRLOCK\"; cat /tmp/vm-l2.out 2>/dev/null || true; exit 1; }

# 3A. Airlock running FIRST under enable_virt_at_load=0, then start KVM concurrently
/bin/airlock-ioctl-check --kvm-torture 200 2 0
echo \"ENABLE_VIRT_AT_LOAD_0_OK\"

# 3B. Unload kvm-amd/kvm-intel + kvm while L2 Airlock Linux VM is actively running
rmmod \"$KVM_ARCH_MOD\"
rmmod kvm
kill -0 \"$l2_pid\"
printf 'dd if=/dev/zero bs=1M count=4 2>/dev/null | md5sum; echo L2_SURVIVED_KVM_UNLOAD_OK; poweroff -f\\n' >&3
wait \"$l2_pid\" || { echo \"L2_AFTER_KVM_RMMOD_FAILED\"; cat /tmp/vm-l2.out /tmp/vmm-l2.log 2>/dev/null || true; exit 1; }
exec 3>&-
grep -q \"L2_SURVIVED_KVM_UNLOAD_OK\" /tmp/vm-l2.out || { echo \"MISSING_L2_SURVIVED\"; cat /tmp/vm-l2.out; exit 1; }
grep -q \"reboot: Power down\" /tmp/vm-l2.out || { echo \"MISSING_L2_POWERDOWN\"; cat /tmp/vm-l2.out; exit 1; }
echo \"UNLOAD_KVM_UNDER_AIRLOCK_OK\"

# 3C. Reload kvm/arch-kvm, start live KVM VM (--kvm-hold), rmmod airlock while KVM is running
insmod /lib/modules/kvm.ko enable_virt_at_load=0
insmod \"/lib/modules/$KVM_ARCH_KO\"
rm -f /tmp/hold.pid /tmp/hold.stop
/bin/airlock-ioctl-check --kvm-hold /tmp/hold.pid /tmp/hold.stop > /tmp/hold.out 2>&1 &
hold_pid=$!
i=0
while [ \"$i\" -lt 200 ] && [ ! -f /tmp/hold.pid ]; do
    kill -0 \"$hold_pid\" 2>/dev/null || { echo \"KVM_HOLD_EARLY_EXIT\"; cat /tmp/hold.out 2>/dev/null || true; exit 1; }
    usleep 50000
    i=$((i + 1))
done
[ -f /tmp/hold.pid ] || { echo \"TIMEOUT_KVM_HOLD\"; cat /tmp/hold.out 2>/dev/null || true; exit 1; }
rmmod airlock
usleep 200000
kill -0 \"$hold_pid\"
touch /tmp/hold.stop
wait \"$hold_pid\" || { echo \"KVM_HOLD_FAILED\"; cat /tmp/hold.out 2>/dev/null || true; exit 1; }
grep -q \"KVM_HOLD_OK\" /tmp/hold.out
echo \"UNLOAD_AIRLOCK_UNDER_KVM_OK\"

# 4. Performance Parity Check: Solo Airlock (!kvm) vs Concurrent (arch KVM loaded + idle KVM VM open)
rmmod \"$KVM_ARCH_MOD\"
rmmod kvm
insmod /lib/modules/airlock.ko
! lsmod | grep -q '^kvm'

make_tg_toml /tmp/perf-solo.toml /tmp/perf-solo.log \"test-guest-perf-solo\"
make_tg_toml /tmp/perf-coexist.toml /tmp/perf-coexist.log \"test-guest-perf-coexist\"

/opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/perf-solo.toml < /dev/null > /tmp/perf-warm.out 2>&1
verify_tg_out /tmp/perf-warm.out \"test-guest-perf-solo\"

t0=$(/bin/airlock-ioctl-check --now-ms)
for i in 1 2 3; do
    /opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/perf-solo.toml < /dev/null > \"/tmp/perf-solo-${i}.out\" 2>&1
    verify_tg_out \"/tmp/perf-solo-${i}.out\" \"test-guest-perf-solo\"
done
t1=$(/bin/airlock-ioctl-check --now-ms)
solo_ms=$((t1 - t0))

insmod /lib/modules/kvm.ko
insmod \"/lib/modules/$KVM_ARCH_KO\"
rm -f /tmp/idle.pid /tmp/idle.stop
/bin/airlock-ioctl-check --kvm-hold /tmp/idle.pid /tmp/idle.stop --idle > /tmp/idle.out 2>&1 &
idle_pid=$!
i=0
while [ \"$i\" -lt 200 ] && [ ! -f /tmp/idle.pid ]; do
    kill -0 \"$idle_pid\" 2>/dev/null || { echo \"KVM_IDLE_EARLY_EXIT\"; cat /tmp/idle.out 2>/dev/null || true; exit 1; }
    usleep 50000
    i=$((i + 1))
done
[ -f /tmp/idle.pid ] || { echo \"TIMEOUT_KVM_IDLE\"; cat /tmp/idle.out 2>/dev/null || true; exit 1; }

t2=$(/bin/airlock-ioctl-check --now-ms)
for i in 1 2 3; do
    /opt/airlock/vmm-io-host-cwasm --airlock -c /tmp/perf-coexist.toml < /dev/null > \"/tmp/perf-coexist-${i}.out\" 2>&1
    verify_tg_out \"/tmp/perf-coexist-${i}.out\" \"test-guest-perf-coexist\"
done
t3=$(/bin/airlock-ioctl-check --now-ms)
coexist_ms=$((t3 - t2))

touch /tmp/idle.stop
wait \"$idle_pid\" || { echo \"KVM_IDLE_FAILED\"; cat /tmp/idle.out 2>/dev/null || true; exit 1; }
grep -q \"KVM_HOLD_OK\" /tmp/idle.out
echo \"AIRLOCK_PERF_PARITY SOLO_MS=${solo_ms} COEXIST_MS=${coexist_ms}\"

# 5. Clean unload & dmesg hygiene check
rmmod airlock
rmmod \"$KVM_ARCH_MOD\"
rmmod kvm
rmmod irqbypass
if dmesg | grep -Eq 'BUG:|WARNING:|Oops:|KASAN:|UBSAN:|soft lockup|hung_task|Call Trace:'; then
    echo \"AIRLOCK_DMESG_ERROR_DETECTED\"
    dmesg | tail -n 100
    exit 1
fi
echo \"AIRLOCK_KVM_CONCURRENT_ALL_OK\"
usleep 100000
poweroff -f
";

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir { path: "lib", mode: 0o755 },
            CpioEntry::Dir { path: "lib/modules", mode: 0o755 },
            CpioEntry::Dir { path: "opt", mode: 0o755 },
            CpioEntry::Dir { path: "opt/airlock", mode: 0o755 },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "lib/modules/irqbypass.ko",
                mode: 0o644,
                data: &irqbypass_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm.ko",
                mode: 0o644,
                data: &kvm_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm-amd.ko",
                mode: 0o644,
                data: &kvm_amd_ko,
            },
            CpioEntry::File {
                path: "lib/modules/kvm-intel.ko",
                mode: 0o644,
                data: &kvm_intel_ko,
            },
            CpioEntry::File {
                path: "bin/airlock-ioctl-check",
                mode: 0o755,
                data: &ioctl_check,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io-host-cwasm",
                mode: 0o755,
                data: &io_host_bin,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io.cwasm",
                mode: 0o644,
                data: &io_mod_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/kloader",
                mode: 0o644,
                data: &kloader_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/initrd-test-guest",
                mode: 0o644,
                data: &l2_initrd_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/bzImage",
                mode: 0o644,
                data: &airlock_bzimage,
            },
            CpioEntry::File {
                path: "opt/airlock/initramfs.cpio.gz",
                mode: 0o644,
                data: &base_initramfs,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let initrd_path = tmp.path().join("initramfs-airlock-kvm-concurrent.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write overlay initramfs");

    let serial = spawn_airlock_l1_initrd(&AirlockL1InitrdSpec {
        test_name: "airlock_and_kvm_concurrent",
        l0,
        tmp,
        num_cpus: 2,
        mem_size: "1024M",
        bzimage: &airlock.bzimage,
        initrd_path: &initrd_path,
        timeout: Duration::from_secs(120),
    });

    assert!(
        !serial.contains("AIRLOCK_DMESG_ERROR_DETECTED"),
        "[airlock_and_kvm_concurrent (l0={})] kernel error detected in L1 dmesg:\n{serial}",
        l0.as_str(),
    );
    for bad in [
        "BUG:",
        "WARNING:",
        "Oops:",
        "KASAN:",
        "UBSAN:",
        "soft lockup",
        "hung_task",
        "Call Trace:",
    ] {
        assert!(
            !serial.contains(bad),
            "[airlock_and_kvm_concurrent (l0={})] unexpected kernel diagnostic {bad:?} in serial:\n{serial}",
            l0.as_str(),
        );
    }
    for expected in [
        "ARBITER_BANNER_OK",
        "CONCURRENT_CPU0_TORTURE_OK",
        "CONCURRENT_MIGRATION_TORTURE_OK",
        "ENABLE_VIRT_AT_LOAD_0_OK",
        "UNLOAD_KVM_UNDER_AIRLOCK_OK",
        "UNLOAD_AIRLOCK_UNDER_KVM_OK",
        "AIRLOCK_PERF_PARITY SOLO_MS=",
        "AIRLOCK_KVM_CONCURRENT_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[airlock_and_kvm_concurrent (l0={})] missing expected marker {expected:?} in serial:\n{serial}",
            l0.as_str(),
        );
    }
    if let Some(line) = serial.lines().find(|l| l.contains("AIRLOCK_PERF_PARITY")) {
        eprintln!("[airlock_and_kvm_concurrent] {line}");
    }
}

/// Boots L1 Linux (`bzImage`) and runs the adversarial `/dev/airlock` + `BridgeShm`
/// hardening test suite (`airlock-hardening-test`) inside L1, verifying zero kernel oops/warnings,
/// zero leaked `linmem_committed_kib`, and clean `rmmod airlock`.
pub fn run_airlock_linux_hardening_test(engine: L0Engine) {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let blobs = linux_blobs_dir();
    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let hardening_test =
        fs::read(&airlock.hardening_test).expect("failed to read airlock-hardening-test");
    let core_motor_cwasm = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");

    let init_script = "#!/bin/sh\n\
set -e\n\
mount -t proc proc /proc\n\
mount -t sysfs sysfs /sys\n\
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true\n\
mkdir -p /tmp\n\
mount -t tmpfs tmpfs /tmp\n\
dmesg -n 1 2>/dev/null || true\n\
insmod /lib/modules/airlock.ko\n\
/bin/airlock-hardening-test /opt/airlock/vmm-core-motor.cwasm\n\
linmem_kib=$(cat /sys/module/airlock/parameters/linmem_committed_kib)\n\
echo \"AIRLOCK_LINMEM_COMMITTED_KIB=$linmem_kib\"\n\
[ \"$linmem_kib\" = \"0\" ]\n\
if dmesg | grep -Eq 'BUG:|WARNING:|Oops:|KASAN:|UBSAN:|soft lockup|hung_task|Call Trace:'; then\n\
    echo \"AIRLOCK_DMESG_ERROR_DETECTED\"\n\
    dmesg | tail -n 80\n\
    exit 1\n\
fi\n\
rmmod airlock\n\
echo \"AIRLOCK_L1_HARDENING_ALL_OK\"\n\
poweroff -f\n";

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir {
                path: "lib",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "lib/modules",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt/airlock",
                mode: 0o755,
            },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "bin/airlock-hardening-test",
                mode: 0o755,
                data: &hardening_test,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let tmp = TempTestDir::new(&format!("airlock-linux-hardening-{}", engine.as_str()));
    let initrd_path = tmp.path().join("initramfs-airlock-hardening.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write hardening initramfs");

    let cmdline = "console=ttyS0 rdinit=/init";
    let serial = match engine {
        L0Engine::Wasm(mode) => {
            let cfg = format!(
                "kernel = \"{}\"\n\
                 initramfs = \"{}\"\n\
                 cmd_line = \"{cmdline}\"\n\
                 num_cpus = 2\n\
                 mem_size = \"768M\"\n\
                 iommu = true\n\
                 blk = []\n",
                airlock.bzimage.display(),
                initrd_path.display(),
            );
            boot_until_autonomous_exit(
                "airlock_linux_hardening",
                mode,
                &tmp,
                &cfg,
                Duration::from_secs(60),
            )
        }
        L0Engine::Chv => boot_chv_until_autonomous_exit(
            "airlock_linux_hardening_chv",
            &tmp,
            2,
            "768M",
            &airlock.bzimage,
            &initrd_path,
            cmdline,
            Duration::from_secs(60),
        ),
    };

    assert!(
        !serial.contains("AIRLOCK_DMESG_ERROR_DETECTED"),
        "[airlock_linux_hardening (l0={})] kernel error detected in L1 dmesg:\n{serial}",
        engine.as_str(),
    );
    for bad in [
        "BUG:",
        "WARNING:",
        "Oops:",
        "KASAN:",
        "UBSAN:",
        "soft lockup",
        "hung_task",
        "Call Trace:",
    ] {
        assert!(
            !serial.contains(bad),
            "[airlock_linux_hardening (l0={})] unexpected kernel diagnostic {bad:?} in serial output:\n{serial}",
            engine.as_str(),
        );
    }
    for expected in [
        "HARDENING_CAP_OK",
        "HARDENING_IOCTL_OK",
        "HARDENING_LOCK_DOS_OK",
        "HARDENING_RING_STORM_OK",
        "HARDENING_TRUNC_SIGKILL_OK",
        "AIRLOCK_HARDENING_ALL_OK",
        "AIRLOCK_LINMEM_COMMITTED_KIB=0",
        "AIRLOCK_L1_HARDENING_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[airlock_linux_hardening (l0={})] missing expected marker {expected:?} in serial output:\n{serial}",
            engine.as_str(),
        );
    }
    assert!(
        serial.contains("HARDENING_KCOV_OK count=") || serial.contains("HARDENING_KCOV_SKIPPED"),
        "[airlock_linux_hardening (l0={})] missing Phase D KCOV marker in serial output:\n{serial}",
        engine.as_str(),
    );
}

const CONFORMANCE_MARKERS: &[&str] = &[
    "CONF_START",
    "CONF_CPUID_OK",
    "CONF_TSC_OK",
    "CONF_GP_MSR_OK",
    "CONF_X2APIC_SELF_IPI_OK",
    "CONF_TPR_MASK_OK",
    "CONF_TSC_DEADLINE_OK",
    "CONF_PV_EOI_OK",
    "CONF_PVCLOCK_OK",
    "CONF_FPU_ISOLATION_OK",
    "CONF_SMP_IPI_OK",
    "CONF_ALL_OK",
];

fn assert_conformance_serial(suite: &str, serial: &str) {
    assert!(
        !serial.contains("CONF_FAIL") && !serial.contains("CONF_TOTAL_FAILURES"),
        "[{suite}] conformance check failed:\n{serial}"
    );
    for marker in CONFORMANCE_MARKERS {
        assert!(
            serial.contains(marker),
            "[{suite}] missing expected conformance marker {marker:?} in serial output:\n{serial}"
        );
    }
}

/// Compiles the standalone bare-metal x86-64 SMP PVH conformance guest ELF
/// (`tests/conformance-guest/{linker.ld,start.S,conformance.c}`) into
/// `target/test-guest/conformance-guest`.
pub fn ensure_conformance_guest_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = repo_root();
        let src_dir = root.join("tests/conformance-guest");
        let out_dir = root.join("target/test-guest");
        let out_bin = out_dir.join("conformance-guest");
        if vmm_prebuilt() {
            require_prebuilt_file(&out_bin, "conformance-guest binary");
            return out_bin;
        }
        fs::create_dir_all(&out_dir).expect("failed to create target/test-guest");
        let tmp_bin = out_dir.join(format!("conformance-guest.tmp.{}", std::process::id()));

        let status = Command::new("gcc")
            .args([
                "-m64",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-ffreestanding",
                "-nostdlib",
                "-fno-pie",
                "-no-pie",
                "-mno-red-zone",
                "-mno-mmx",
                "-mno-sse",
                "-mno-sse2",
                "-mcmodel=small",
                "-T",
            ])
            .arg(src_dir.join("linker.ld"))
            .arg(src_dir.join("start.S"))
            .arg(src_dir.join("conformance.c"))
            .arg("-o")
            .arg(&tmp_bin)
            .status()
            .expect("failed to invoke gcc for conformance-guest");
        assert!(status.success(), "gcc failed to build conformance-guest");
        fs::rename(&tmp_bin, &out_bin).expect("failed to install target/test-guest/conformance-guest");
        assert!(out_bin.is_file(), "conformance-guest binary missing after build");
        out_bin
    })
}

/// Runs the bare-metal x86-64 SMP conformance guest directly on L0 KVM (`vmm-io-host-cwasm`)
/// and verifies all 10 conformance markers pass.
pub fn run_conformance_guest_kvm(mode: VmmMode) {
    let bin = ensure_conformance_guest_binary();
    let tmp = TempTestDir::new(&format!("conformance-kvm-{}", mode.as_str()));
    let cfg = format!(
        "pvh = \"{}\"\n\
         cmd_line = \"\"\n\
         num_cpus = 2\n\
         mem_size = \"64M\"\n\
         blk = []\n",
        bin.display(),
    );
    let serial = boot_until_autonomous_exit(
        "conformance_guest_kvm",
        mode,
        &tmp,
        &cfg,
        Duration::from_secs(30),
    );
    assert_conformance_serial(&format!("conformance_guest_kvm ({})", mode.as_str()), &serial);
}

/// Runs the exact same bare-metal x86-64 SMP conformance guest inside L1 Linux under `/dev/airlock`
/// (`vmm-io-host-cwasm --airlock --core-wasm vmm-core-motor.cwasm`), verifies all 10 conformance
/// markers, zero dmesg oops/warnings, zero leaked `linmem_committed_kib`, and clean `rmmod airlock`.
pub fn run_conformance_guest_airlock(engine: L0Engine) {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let conf_bin = ensure_conformance_guest_binary();
    let blobs = linux_blobs_dir();
    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let conf_bytes = fs::read(conf_bin).expect("failed to read conformance-guest");
    let io_host_cwasm =
        fs::read(vmm_dir.join("vmm-io-host-cwasm")).expect("failed to read vmm-io-host-cwasm");
    let io_cwasm = fs::read(vmm_dir.join("vmm-io.cwasm")).expect("failed to read vmm-io.cwasm");
    let core_motor_cwasm = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");

    let vm_toml = b"log_file = \"/tmp/vmm-conformance.log\"\n\
log_level = \"info\"\n\
pvh = \"/opt/airlock/conformance-guest\"\n\
cmd_line = \"\"\n\
num_cpus = 2\n\
mem_size = \"64M\"\n\
blk = []\n";

    let init_script = "#!/bin/sh\n\
set -e\n\
mount -t proc proc /proc\n\
mount -t sysfs sysfs /sys\n\
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
mkdir -p /tmp\n\
mount -t tmpfs tmpfs /tmp\n\
dmesg -n 1 2>/dev/null || true\n\
insmod /lib/modules/airlock.ko\n\
set +e\n\
/opt/airlock/vmm-io-host-cwasm -c /opt/airlock/vm-conformance.toml -w /opt/airlock/vmm-io.cwasm --airlock --core-wasm /opt/airlock/vmm-core-motor.cwasm\n\
vmm_rc=$?\n\
set -e\n\
echo \"AIRLOCK_CONFORMANCE_VMM_RC=$vmm_rc\"\n\
if [ \"$vmm_rc\" != \"0\" ]; then\n\
    cat /tmp/vmm-conformance.log 2>/dev/null || true\n\
fi\n\
linmem_kib=$(cat /sys/module/airlock/parameters/linmem_committed_kib)\n\
echo \"AIRLOCK_LINMEM_COMMITTED_KIB=$linmem_kib\"\n\
if dmesg | grep -Eq 'BUG:|WARNING:|Oops:|KASAN:|UBSAN:|soft lockup|hung_task|Call Trace:'; then\n\
    echo \"AIRLOCK_DMESG_ERROR_DETECTED\"\n\
    dmesg | tail -n 80\n\
    exit 1\n\
fi\n\
rmmod airlock\n\
[ \"$vmm_rc\" = \"0\" ]\n\
[ \"$linmem_kib\" = \"0\" ]\n\
echo \"AIRLOCK_L1_CONFORMANCE_ALL_OK\"\n\
poweroff -f\n";

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir {
                path: "lib",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "lib/modules",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt",
                mode: 0o755,
            },
            CpioEntry::Dir {
                path: "opt/airlock",
                mode: 0o755,
            },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "opt/airlock/conformance-guest",
                mode: 0o755,
                data: &conf_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io-host-cwasm",
                mode: 0o755,
                data: &io_host_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io.cwasm",
                mode: 0o644,
                data: &io_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/vm-conformance.toml",
                mode: 0o644,
                data: vm_toml,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let tmp = TempTestDir::new(&format!("conformance-airlock-{}", engine.as_str()));
    let initrd_path = tmp.path().join("initramfs-conformance-airlock.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write conformance initramfs");

    let cmdline = "console=ttyS0 rdinit=/init";
    let serial = match engine {
        L0Engine::Wasm(mode) => {
            let cfg = format!(
                "kernel = \"{}\"\n\
                 initramfs = \"{}\"\n\
                 cmd_line = \"{cmdline}\"\n\
                 num_cpus = 2\n\
                 mem_size = \"768M\"\n\
                 iommu = true\n\
                 blk = []\n",
                airlock.bzimage.display(),
                initrd_path.display(),
            );
            boot_until_autonomous_exit(
                "conformance_guest_airlock",
                mode,
                &tmp,
                &cfg,
                Duration::from_secs(60),
            )
        }
        L0Engine::Chv => boot_chv_until_autonomous_exit(
            "conformance_guest_airlock_chv",
            &tmp,
            2,
            "768M",
            &airlock.bzimage,
            &initrd_path,
            cmdline,
            Duration::from_secs(60),
        ),
    };

    assert!(
        !serial.contains("AIRLOCK_DMESG_ERROR_DETECTED"),
        "[conformance_guest_airlock (l0={})] kernel error detected in L1 dmesg:\n{serial}",
        engine.as_str(),
    );
    for bad in [
        "BUG:",
        "WARNING:",
        "Oops:",
        "KASAN:",
        "UBSAN:",
        "soft lockup",
        "hung_task",
        "Call Trace:",
    ] {
        assert!(
            !serial.contains(bad),
            "[conformance_guest_airlock (l0={})] unexpected kernel diagnostic {bad:?} in serial output:\n{serial}",
            engine.as_str(),
        );
    }
    assert_conformance_serial(
        &format!("conformance_guest_airlock (l0={})", engine.as_str()),
        &serial,
    );
    assert!(
        serial.contains("CONF_PV_EOI_ACCEL_OK")
            || serial.contains("[CONF_INFO] pv_eoi=apicv_fallback"),
        "[conformance_guest_airlock (l0={})] missing expected PV-EOI marker ('CONF_PV_EOI_ACCEL_OK' or '[CONF_INFO] pv_eoi=apicv_fallback') in serial output:\n{serial}",
        engine.as_str(),
    );
    for expected in [
        "AIRLOCK_CONFORMANCE_VMM_RC=0",
        "AIRLOCK_LINMEM_COMMITTED_KIB=0",
        "AIRLOCK_L1_CONFORMANCE_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[conformance_guest_airlock (l0={})] missing expected marker {expected:?} in serial output:\n{serial}",
            engine.as_str(),
        );
    }
}

pub struct AlpineStageFile<'a> {
    pub src: &'a Path,
    pub dst_in_guest: &'a str,
    pub mode_octal: u32,
}

pub struct AlpineStageSpec<'a> {
    pub src_alpine_raw: &'a Path,
    pub dst_alpine_raw: &'a Path,
    pub resize_bytes: Option<u64>,
    pub ssh_priv_key: Option<&'a Path>,
    pub allow_tcp_forwarding: bool,
    pub autologin_shell_script: Option<&'a str>,
    pub custom_interfaces: Option<&'a str>,
    pub extra_dirs: &'a [&'a str],
    pub extra_files: &'a [AlpineStageFile<'a>],
}

/// Copies `spec.src_alpine_raw` sparsely to `spec.dst_alpine_raw`, optionally grows MBR
/// partition 3 (`part3.ext4`) via `e2fsck` + `resize2fs`, and injects SSH keys, `sshd_config`,
/// autologin `inittab`, custom `/etc/network/interfaces`, and arbitrary files via `debugfs -w`
/// without requiring root privileges or loop mounts.
pub fn stage_alpine_raw(spec: &AlpineStageSpec<'_>, stage_dir: &Path) {
    fs::create_dir_all(stage_dir).expect("failed to create stage_alpine_raw stage_dir");
    let _ = fs::remove_file(spec.dst_alpine_raw);
    copy_sparse_raw(spec.src_alpine_raw, spec.dst_alpine_raw);

    let raw_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(spec.dst_alpine_raw)
        .expect("failed to open scratch dst_alpine_raw");
    let orig_total_bytes = raw_file.metadata().expect("stat dst_alpine_raw").len();

    let mut part_entry = [0u8; 8];
    raw_file
        .read_exact_at(&mut part_entry, 0x1be + 2 * 16 + 8)
        .expect("failed to read MBR partition 3 entry");
    let start_sec = u32::from_le_bytes(part_entry[0..4].try_into().unwrap()) as u64;
    let orig_num_sec = u32::from_le_bytes(part_entry[4..8].try_into().unwrap()) as u64;
    let part_off = (start_sec * 512) as i64;
    let orig_part_len = (orig_num_sec * 512) as usize;

    let part3_path = stage_dir.join("part3.ext4");
    {
        let part3_out = File::create(&part3_path).expect("failed to create part3.ext4");
        copy_file_slice(&raw_file, part_off, &part3_out, 0, orig_part_len);
    }

    let final_part_len = if let Some(new_total_bytes) = spec.resize_bytes {
        assert!(
            new_total_bytes >= orig_total_bytes && new_total_bytes.is_multiple_of(512),
            "invalid resize_bytes={new_total_bytes} (orig={orig_total_bytes})"
        );
        raw_file
            .set_len(new_total_bytes)
            .expect("failed to grow dst_alpine_raw");
        let new_total_sec = (new_total_bytes / 512) as u32;
        let new_num_sec = new_total_sec - (start_sec as u32);
        raw_file
            .write_all_at(&new_num_sec.to_le_bytes(), 0x1be + 2 * 16 + 12)
            .expect("failed to update MBR partition 3 sector count");

        let new_part_bytes = (new_num_sec as u64) * 512;
        {
            let part3_grow = OpenOptions::new()
                .write(true)
                .open(&part3_path)
                .expect("failed to reopen part3.ext4 for resize");
            part3_grow
                .set_len(new_part_bytes)
                .expect("failed to extend part3.ext4");
        }
        let _ = Command::new("/usr/sbin/e2fsck")
            .arg("-fy")
            .arg(&part3_path)
            .output()
            .expect("failed to run pre-resize e2fsck on part3.ext4");
        let resize_out = Command::new("/usr/sbin/resize2fs")
            .arg(&part3_path)
            .output()
            .expect("failed to run /usr/sbin/resize2fs on part3.ext4");
        assert!(
            resize_out.status.success(),
            "resize2fs failed: {}",
            String::from_utf8_lossy(&resize_out.stderr)
        );
        new_part_bytes as usize
    } else {
        let _ = Command::new("/usr/sbin/e2fsck")
            .arg("-fy")
            .arg(&part3_path)
            .output()
            .expect("failed to run pre-debugfs e2fsck on part3.ext4");
        orig_part_len
    };

    let mut cmds = String::new();

    if let Some(ssh_priv_key) = spec.ssh_priv_key {
        let keygen = Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(ssh_priv_key)
            .output()
            .expect("failed to invoke ssh-keygen -y");
        assert!(keygen.status.success(), "ssh-keygen -y failed");
        let ak_path = stage_dir.join("authorized_keys");
        fs::write(&ak_path, &keygen.stdout).expect("failed to write staged authorized_keys");
        cmds.push_str(&format!(
            "mkdir /root/.ssh\n\
             set_inode_field /root/.ssh mode 040700\n\
             set_inode_field /root/.ssh uid 0\n\
             set_inode_field /root/.ssh gid 0\n\
             rm /root/.ssh/authorized_keys\n\
             write {} /root/.ssh/authorized_keys\n\
             set_inode_field /root/.ssh/authorized_keys mode 0100600\n\
             set_inode_field /root/.ssh/authorized_keys uid 0\n\
             set_inode_field /root/.ssh/authorized_keys gid 0\n",
            ak_path.display()
        ));
    }

    if spec.allow_tcp_forwarding {
        let sshd_dropin = stage_dir.join("airlock-sshd.conf");
        fs::write(&sshd_dropin, "AllowTcpForwarding yes\nGatewayPorts yes\n")
            .expect("failed to write airlock-sshd.conf");
        cmds.push_str(&format!(
            "mkdir /etc/ssh/sshd_config.d\n\
             rm /etc/ssh/sshd_config.d/airlock.conf\n\
             write {} /etc/ssh/sshd_config.d/airlock.conf\n\
             set_inode_field /etc/ssh/sshd_config.d/airlock.conf mode 0100644\n\
             set_inode_field /etc/ssh/sshd_config.d/airlock.conf uid 0\n\
             set_inode_field /etc/ssh/sshd_config.d/airlock.conf gid 0\n",
            sshd_dropin.display()
        ));
    }

    if let Some(shell_script_in_guest) = spec.autologin_shell_script {
        let inittab_path = stage_dir.join("inittab");
        let inittab_body = format!(
            "::sysinit:/sbin/openrc sysinit\n\
             ::sysinit:/sbin/openrc boot\n\
             ::wait:/sbin/openrc default\n\
             tty1::respawn:/sbin/getty 38400 tty1\n\
             ::ctrlaltdel:/sbin/reboot\n\
             ::shutdown:/sbin/openrc shutdown\n\
             ttyS0::respawn:/sbin/getty -n -l {shell_script_in_guest} -L 0 ttyS0 vt100\n"
        );
        fs::write(&inittab_path, inittab_body).expect("failed to write staged inittab");
        cmds.push_str(&format!(
            "rm /etc/inittab\n\
             write {} /etc/inittab\n\
             set_inode_field /etc/inittab mode 0100644\n\
             set_inode_field /etc/inittab uid 0\n\
             set_inode_field /etc/inittab gid 0\n",
            inittab_path.display()
        ));
    }

    if let Some(interfaces_body) = spec.custom_interfaces {
        let ifaces_path = stage_dir.join("interfaces");
        fs::write(&ifaces_path, interfaces_body).expect("failed to write staged interfaces");
        cmds.push_str(&format!(
            "rm /etc/network/interfaces\n\
             write {} /etc/network/interfaces\n\
             set_inode_field /etc/network/interfaces mode 0100644\n\
             set_inode_field /etc/network/interfaces uid 0\n\
             set_inode_field /etc/network/interfaces gid 0\n",
            ifaces_path.display()
        ));
    }

    for dir in spec.extra_dirs {
        cmds.push_str(&format!(
            "mkdir {dir}\n\
             set_inode_field {dir} mode 040755\n\
             set_inode_field {dir} uid 0\n\
             set_inode_field {dir} gid 0\n"
        ));
    }

    for f in spec.extra_files {
        assert!(
            f.src.is_file(),
            "stage_alpine_raw: missing source file '{}'",
            f.src.display()
        );
        cmds.push_str(&format!(
            "rm {dst}\n\
             write {src} {dst}\n\
             set_inode_field {dst} mode 010{mode:04o}\n\
             set_inode_field {dst} uid 0\n\
             set_inode_field {dst} gid 0\n",
            src = f.src.display(),
            dst = f.dst_in_guest,
            mode = f.mode_octal & 0o7777,
        ));
    }

    let mut debugfs = Command::new("/usr/sbin/debugfs")
        .arg("-w")
        .arg(&part3_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn /usr/sbin/debugfs");
    debugfs
        .stdin
        .take()
        .unwrap()
        .write_all(cmds.as_bytes())
        .expect("failed to feed commands to debugfs");
    let debugfs_out = debugfs.wait_with_output().expect("debugfs wait failed");
    let stderr_str = String::from_utf8_lossy(&debugfs_out.stderr);
    assert!(
        debugfs_out.status.success() && !stderr_str.contains("write:"),
        "debugfs staging failed: {stderr_str}"
    );

    let _ = Command::new("/usr/sbin/e2fsck")
        .arg("-fy")
        .arg(&part3_path)
        .output()
        .expect("failed to run post-debugfs e2fsck on part3.ext4");

    {
        let part3_in = File::open(&part3_path).expect("failed to reopen part3.ext4");
        copy_file_slice(&part3_in, 0, &raw_file, part_off, final_part_len);
    }
    let _ = fs::remove_file(&part3_path);
}

#[derive(Debug, Clone)]
pub struct AirlockMotorOsArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_motor_os_artifacts() -> AirlockMotorOsArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let moto_dir = motor_os_release_dir();
    let ssh_key = moto_dir.join("test.key");
    let l1_template_raw = airlock.dir.join("l1-airlock-motor-os-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&l1_template_raw, "l1-airlock-motor-os-template.raw");
        return AirlockMotorOsArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let stock_kloader = moto_dir.join("kloader");
    let stock_initrd = moto_dir.join("initrd");
    let src_alpine = blobs.join("alpine.raw");

    for required in [
        &imager,
        &qcow2,
        &stock_kloader,
        &stock_initrd,
        &ssh_key,
        &src_alpine,
    ] {
        assert!(
            required.is_file(),
            "missing required Airlock Motor OS artifact '{}'",
            required.display()
        );
    }

    let stage_dir = airlock.dir.join("airlock-motor-os-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).expect("failed to create target/airlock/airlock-motor-os-stage");

    let l2_raw = stage_dir.join("l2-motor-os.raw");
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l2_raw.to_str().unwrap(),
            "--size",
            "256M",
        ],
    );

    let l2_net_toml = stage_dir.join("l2-sys-net.toml");
    fs::write(
        &l2_net_toml,
        "auto_icmp_echo_reply = true\n\
         loopback = true\n\
         max_icmp_error_rate = 200\n\
         max_rst_rate = 200\n\
         max_syn_cookie_rate = 1000\n\n\
         [devices.net0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         cidrs = [\"192.168.5.2/24\"]\n\
         dns_servers = [\"8.8.8.8\"]\n\n\
         [[devices.net0.routes]]\n\
         ip_network = \"0.0.0.0/0\"\n\
         gateway = \"192.168.5.1\"\n",
    )
    .expect("failed to write l2-sys-net.toml");
    run_imager(
        &imager,
        &[
            "put",
            l2_raw.to_str().unwrap(),
            l2_net_toml.to_str().unwrap(),
            "/system/cfg/sys-net.toml",
        ],
    );

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         pvh = \"/opt/airlock/kloader\"\n\
         initramfs = \"/opt/airlock/initrd\"\n\
         cmd_line = \"system-tty\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/opt/airlock/l2-motor-os.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         mtu = 1500\n\
         if_name = \"tap0:192.168.5.1/24\"\n",
    )
    .expect("failed to write vm-l2.toml");

    let run_l2_sh = stage_dir.join("run-l2.sh");
    fs::write(
        &run_l2_sh,
        "#!/bin/sh\n\
         set -e\n\
         lsmod | grep -q '^airlock ' || insmod /opt/airlock/airlock.ko\n\
         exec /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml \"$@\"\n",
    )
    .expect("failed to write run-l2.sh");

    let l1_template_raw = airlock.dir.join("l1-airlock-motor-os-template.raw");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let host_io_wasm = vmm_dir.join("vmm-io-host-wasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let io_wasm = vmm_dir.join("vmm-io.wasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(2 * 1024 * 1024 * 1024),
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: true,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: None,
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.irqbypass_ko,
                    dst_in_guest: "/opt/airlock/irqbypass.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_ko,
                    dst_in_guest: "/opt/airlock/kvm.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_amd_ko,
                    dst_in_guest: "/opt/airlock/kvm-amd.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_intel_ko,
                    dst_in_guest: "/opt/airlock/kvm-intel.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &host_io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-wasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io.wasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &stock_kloader,
                    dst_in_guest: "/opt/airlock/kloader",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &stock_initrd,
                    dst_in_guest: "/opt/airlock/initrd",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_raw,
                    dst_in_guest: "/opt/airlock/l2-motor-os.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_toml,
                    dst_in_guest: "/opt/airlock/vm-l2.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &run_l2_sh,
                    dst_in_guest: "/opt/airlock/run-l2.sh",
                    mode_octal: 0o755,
                },
            ],
        },
        &stage_dir,
    );

    let _ = fs::remove_dir_all(&stage_dir);

    AirlockMotorOsArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_motor_os_artifacts() -> &'static AirlockMotorOsArtifacts {
    static AIRLOCK_MOTO: OnceLock<AirlockMotorOsArtifacts> = OnceLock::new();
    AIRLOCK_MOTO.get_or_init(build_airlock_motor_os_artifacts)
}

fn build_airlock_l2_motor_os_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    let proxy = format!(
        "ssh -F /dev/null -o ProxyCommand=none -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
         -o ConnectTimeout=5 -i {} -W %h:%p -p 22 root@192.168.8.2",
        key_path.display()
    );
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy}"))
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("2222")
        .arg("motor@192.168.5.2")
        .arg(remote_cmd);
    cmd
}

/// Sub-step `(l.3)`: Boots disk-backed L1 Alpine Linux (`airlock.bzimage` + `virtio-iommu`),
/// loads out-of-tree `airlock.ko` (with zero KVM modules loaded), runs `vmm-io-host --airlock`
/// to boot SMP full Motor OS in L2 (`virtio-blk` + `tap0:192.168.5.1/24` `virtio-net` + `russhd`),
/// verifies ICMP + SSH (`motor@192.168.5.2:2222` via L1 `sshd`), clean L2 shutdown, clean
/// `rmmod airlock` in L1, and clean L1 -> L0 ACPI S5 shutdown.
pub fn boot_airlock_linux_motor_os(mode: VmmMode, tmp: &TempTestDir, has_host_tap: bool) {
    boot_airlock_linux_motor_os_with_l0(L0Engine::Wasm(mode), mode, tmp, has_host_tap);
}

pub fn boot_airlock_linux_motor_os_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
    has_host_tap: bool,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_motor_os_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-motor-os.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => "/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml\n",
        VmmMode::Wasm => "/opt/airlock/vmm-io-host-wasm --airlock -c /opt/airlock/vm-l2.toml\n",
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: has_host_tap.then_some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"AIRLOCK_L1_READY",
        Duration::from_secs(40),
    ) else {
        sess.fail(
            "airlock_linux_motor_os",
            mode.as_str(),
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 40s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(
            b"dmesg | grep -q virtio_iommu && ! lsmod | grep -q '^kvm' && insmod /opt/airlock/airlock.ko && echo L1_AIRLOCK_INSMOD_OK\n",
        )
        .expect("failed to send insmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_AIRLOCK_INSMOD_OK",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_motor_os",
            mode.as_str(),
            "L1 failed virtio_iommu / !kvm / insmod airlock.ko check",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 Motor OS launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_motor_rush_from(&state, cursor, Duration::from_secs(45)) else {
        sess.fail(
            "airlock_linux_motor_os",
            mode.as_str(),
            "L2 nested full Motor OS on airlock.ko did not boot to rush within 45s",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"ping -c 2 192.168.5.1\r")
        .expect("failed to send ping command to L2 console");
    sess.stdin.flush().expect("failed to flush L2 ping command");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"bytes from 192.168.5.1",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_motor_os",
            mode.as_str(),
            "L2 Motor OS failed to receive ICMP echo reply from L1 Linux tap0 (192.168.5.1)",
        );
    };
    cursor = next_pos;

    if has_host_tap {
        let ssh_deadline = Instant::now() + Duration::from_secs(25);
        let mut last_err = String::new();
        let mut ssh_stdout = None;
        while Instant::now() < ssh_deadline {
            match build_airlock_l2_motor_os_ssh_command(
                &key_copy,
                "echo L2_SSH_OK_$(uname -s)_$(nproc)",
            )
            .output()
            {
                Ok(out) if out.status.success() => {
                    ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                    break;
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            thread::sleep(Duration::from_millis(400));
        }

        let Some(ssh_out) = ssh_stdout else {
            sess.fail(
                "airlock_linux_motor_os",
                mode.as_str(),
                format!(
                    "SSH into L2 russhd (motor@192.168.5.2:2222 via L1 sshd root@192.168.8.2:22) failed: {last_err}"
                ),
            );
        };
        if !ssh_out.contains("L2_SSH_OK_Motor OS_2") {
            sess.fail(
                "airlock_linux_motor_os",
                mode.as_str(),
                format!("unexpected L2 Motor OS SSH command output: {ssh_out:?}"),
            );
        }

        let _ = build_airlock_l2_motor_os_ssh_command(&key_copy, "shutdown").status();
        let Some(next_pos) =
            wait_for_serial_from(&state, cursor, b"vm_exit: bye.", Duration::from_secs(15))
        else {
            sess.fail(
                "airlock_linux_motor_os",
                mode.as_str(),
                "L2 Motor OS did not emit 'vm_exit: bye.' after SSH shutdown",
            );
        };
        cursor = next_pos;
    } else {
        sess.stdin
            .write_all(b"echo L2_RUSH_OK_$(uname -s)_$(nproc)\r")
            .expect("failed to send echo to L2 rush");
        sess.stdin.flush().expect("failed to flush L2 rush");
        let Some(next_pos) = wait_for_serial_from(
            &state,
            cursor,
            b"L2_RUSH_OK_Motor OS_2",
            Duration::from_secs(15),
        ) else {
            sess.fail(
                "airlock_linux_motor_os",
                mode.as_str(),
                "L2 rush echo check failed in no-host-TAP mode",
            );
        };
        cursor = next_pos;

        sess.stdin
            .write_all(b"\x02q")
            .expect("failed to send Ctrl-b q to L2");
        sess.stdin.flush().expect("failed to flush Ctrl-b q");
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"rmmod airlock && echo L1_RMMOD_AFTER_L2_OK\n")
        .expect("failed to send rmmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RMMOD_AFTER_L2_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "airlock_linux_motor_os",
            mode.as_str(),
            "L1 shell did not resume and cleanly unload airlock.ko (rmmod airlock) after L2 teardown",
        );
    }

    sess.finish_from_l1_linux("airlock_linux_motor_os", mode.as_str());
}

#[derive(Debug, Clone)]
pub struct AirlockLinuxInitrdArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
}

fn build_airlock_linux_initrd_artifacts() -> AirlockLinuxInitrdArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let l1_template_raw = airlock.dir.join("l1-airlock-initrd-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_template_raw, "l1-airlock-initrd-template.raw");
        return AirlockLinuxInitrdArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
        };
    }

    let blobs = linux_blobs_dir();

    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");
    let l2_initramfs = blobs.join("initramfs.cpio.gz");

    for required in [&src_alpine, &l2_bzimage, &l2_initramfs] {
        assert!(
            required.is_file(),
            "missing required Airlock Linux initrd artifact '{}'",
            required.display()
        );
    }

    let stage_dir = airlock.dir.join("airlock-linux-initrd-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/airlock/airlock-linux-initrd-stage");

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         initramfs = \"/opt/airlock/initramfs.cpio.gz\"\n\
         cmd_line = \"console=ttyS0 rdinit=/init\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = []\n",
    )
    .expect("failed to write vm-l2.toml");

    let l1_template_raw = airlock.dir.join("l1-airlock-initrd-template.raw");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let host_io_wasm = vmm_dir.join("vmm-io-host-wasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let io_wasm = vmm_dir.join("vmm-io.wasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(1536 * 1024 * 1024),
            ssh_priv_key: None,
            allow_tcp_forwarding: false,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: Some("auto lo\niface lo inet loopback\n"),
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &host_io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-wasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io.wasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_bzimage,
                    dst_in_guest: "/opt/airlock/bzImage",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_initramfs,
                    dst_in_guest: "/opt/airlock/initramfs.cpio.gz",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_toml,
                    dst_in_guest: "/opt/airlock/vm-l2.toml",
                    mode_octal: 0o644,
                },
            ],
        },
        &stage_dir,
    );

    let _ = fs::remove_dir_all(&stage_dir);

    AirlockLinuxInitrdArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
    }
}

pub fn ensure_airlock_linux_initrd_artifacts() -> &'static AirlockLinuxInitrdArtifacts {
    static AIRLOCK_INITRD: OnceLock<AirlockLinuxInitrdArtifacts> = OnceLock::new();
    AIRLOCK_INITRD.get_or_init(build_airlock_linux_initrd_artifacts)
}

/// Sub-step `(l.4)` Scenario 3: Boots disk-backed L1 Alpine Linux (`virtio-iommu`), loads
/// `airlock.ko` (`!kvm`), launches `vmm-io-host --airlock` to boot SMP Linux (`bzImage` 6.14 +
/// `initramfs.cpio.gz`) in L2, verifies interactive serial shell over `ttyS0` (COM1 IRQ 4),
/// clean L2 `poweroff -f`, clean `rmmod airlock` in L1, and clean L1 -> L0 shutdown.
pub fn boot_airlock_linux_initrd(mode: VmmMode, tmp: &TempTestDir) {
    boot_airlock_linux_initrd_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

pub fn boot_airlock_linux_initrd_with_l0(l0: L0Engine, mode: VmmMode, tmp: &TempTestDir) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_linux_initrd_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-initrd.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let l1_launch = match mode {
        VmmMode::Cwasm => "/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml\n",
        VmmMode::Wasm => "/opt/airlock/vmm-io-host-wasm --airlock -c /opt/airlock/vm-l2.toml\n",
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: None,
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"AIRLOCK_L1_READY",
        Duration::from_secs(40),
    ) else {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 40s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(
            b"dmesg | grep -q virtio_iommu && ! lsmod | grep -q '^kvm' && insmod /opt/airlock/airlock.ko && echo L1_AIRLOCK_INSMOD_OK\n",
        )
        .expect("failed to send insmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_AIRLOCK_INSMOD_OK",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L1 failed virtio_iommu / !kvm / insmod airlock.ko check",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 Linux launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"BusyBox initramfs booted successfully in WASM VMM!",
        Duration::from_secs(45),
    ) else {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L2 Linux 6.14 + initramfs on airlock.ko did not reach BusyBox banner within 45s",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"echo L2_LINUX_OK_$(uname -s)_$(nproc)\n")
        .expect("failed to send command to L2 BusyBox shell");
    sess.stdin.flush().expect("failed to flush L2 BusyBox command");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L2_LINUX_OK_Linux_2",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L2 BusyBox shell command over ttyS0 (COM1 IRQ 4) failed",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(b"poweroff -f\n")
        .expect("failed to send poweroff -f to L2 BusyBox shell");
    sess.stdin.flush().expect("failed to flush poweroff -f");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"reboot: Power down",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L2 Linux did not emit 'reboot: Power down' on poweroff -f",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"rmmod airlock && echo L1_RMMOD_AFTER_LINUX_INITRD_OK\n")
        .expect("failed to send rmmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RMMOD_AFTER_LINUX_INITRD_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "airlock_linux_initrd",
            mode.as_str(),
            "L1 shell did not resume and cleanly unload airlock.ko after L2 Linux ACPI S5 shutdown",
        );
    }

    sess.finish_from_l1_linux("airlock_linux_initrd", mode.as_str());
}

#[derive(Debug, Clone)]
pub struct AirlockAlpineArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_alpine_artifacts() -> AirlockAlpineArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let ssh_key = airlock.ssh_key.clone();
    let l1_template_raw = airlock.dir.join("l1-airlock-alpine-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_template_raw, "l1-airlock-alpine-template.raw");
        return AirlockAlpineArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");

    for required in [&ssh_key, &src_alpine, &l2_bzimage] {
        assert!(
            required.is_file(),
            "missing required Airlock Alpine artifact '{}'",
            required.display()
        );
    }

    let stage_dir = airlock.dir.join("airlock-alpine-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).expect("failed to create target/airlock/airlock-alpine-stage");

    let l2_alpine = stage_dir.join("l2-alpine.raw");
    let l2_stage = stage_dir.join("l2-ext4");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l2_alpine,
            resize_bytes: None,
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: false,
            autologin_shell_script: None,
            custom_interfaces: Some(
                "auto lo\n\
                 iface lo inet loopback\n\n\
                 auto eth0\n\
                 iface eth0 inet static\n\
                     address 192.168.5.2/24\n\
                     gateway 192.168.5.1\n",
            ),
            extra_dirs: &[],
            extra_files: &[],
        },
        &l2_stage,
    );

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/opt/airlock/l2-alpine.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         mtu = 1500\n\
         if_name = \"tap0:192.168.5.1/24\"\n",
    )
    .expect("failed to write vm-l2.toml");

    let run_l2_sh = stage_dir.join("run-l2.sh");
    fs::write(
        &run_l2_sh,
        "#!/bin/sh\n\
         set -e\n\
         lsmod | grep -q '^airlock ' || insmod /opt/airlock/airlock.ko\n\
         exec /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml \"$@\"\n",
    )
    .expect("failed to write run-l2.sh");

    let l1_template_raw = airlock.dir.join("l1-airlock-alpine-template.raw");
    let l1_stage = stage_dir.join("l1-ext4");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let host_io_wasm = vmm_dir.join("vmm-io-host-wasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let io_wasm = vmm_dir.join("vmm-io.wasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(2560 * 1024 * 1024),
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: true,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: None,
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.irqbypass_ko,
                    dst_in_guest: "/opt/airlock/irqbypass.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_ko,
                    dst_in_guest: "/opt/airlock/kvm.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_amd_ko,
                    dst_in_guest: "/opt/airlock/kvm-amd.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &airlock.kvm_intel_ko,
                    dst_in_guest: "/opt/airlock/kvm-intel.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &host_io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-wasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io.wasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_bzimage,
                    dst_in_guest: "/opt/airlock/bzImage",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_alpine,
                    dst_in_guest: "/opt/airlock/l2-alpine.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_toml,
                    dst_in_guest: "/opt/airlock/vm-l2.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &run_l2_sh,
                    dst_in_guest: "/opt/airlock/run-l2.sh",
                    mode_octal: 0o755,
                },
            ],
        },
        &l1_stage,
    );

    let _ = fs::remove_dir_all(&stage_dir);

    AirlockAlpineArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_alpine_artifacts() -> &'static AirlockAlpineArtifacts {
    static AIRLOCK_ALPINE: OnceLock<AirlockAlpineArtifacts> = OnceLock::new();
    AIRLOCK_ALPINE.get_or_init(build_airlock_alpine_artifacts)
}

fn build_airlock_l2_alpine_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    let proxy = format!(
        "ssh -F /dev/null -o ProxyCommand=none -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
         -o ConnectTimeout=5 -i {} -W %h:%p -p 22 root@192.168.8.2",
        key_path.display()
    );
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy}"))
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("22")
        .arg("root@192.168.5.2")
        .arg(remote_cmd);
    cmd
}

/// Sub-step `(l.4)` Scenario 4: Boots disk-backed L1 Alpine Linux (`1536M` RAM + `virtio-iommu`),
/// loads `airlock.ko` (`!kvm`), launches `vmm-io-host --airlock` to boot SMP full Alpine Linux
/// in L2 (`virtio-blk` + `tap0:192.168.5.1/24` `virtio-net` + OpenSSH), verifies ICMP + SSH
/// (`root@192.168.5.2:22` via L1 `sshd`), clean L2 `poweroff`, clean `rmmod airlock` in L1,
/// and clean L1 -> L0 shutdown.
pub fn boot_airlock_linux_alpine(mode: VmmMode, tmp: &TempTestDir, has_host_tap: bool) {
    boot_airlock_linux_alpine_with_l0(L0Engine::Wasm(mode), mode, tmp, has_host_tap);
}

pub fn boot_airlock_linux_alpine_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
    has_host_tap: bool,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_alpine_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-alpine.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => "/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml\n",
        VmmMode::Wasm => "/opt/airlock/vmm-io-host-wasm --airlock -c /opt/airlock/vm-l2.toml\n",
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: has_host_tap.then_some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"AIRLOCK_L1_READY",
        Duration::from_secs(40),
    ) else {
        sess.fail(
            "airlock_linux_alpine",
            mode.as_str(),
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 40s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(
            b"dmesg | grep -q virtio_iommu && ! lsmod | grep -q '^kvm' && insmod /opt/airlock/airlock.ko && echo L1_AIRLOCK_INSMOD_OK\n",
        )
        .expect("failed to send insmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_AIRLOCK_INSMOD_OK",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_alpine",
            mode.as_str(),
            "L1 failed virtio_iommu / !kvm / insmod airlock.ko check",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 Alpine launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "airlock_linux_alpine",
            mode.as_str(),
            "L2 nested full Alpine Linux on airlock.ko did not reach 'alpine-vm login:' within 60s",
        );
    };
    cursor = next_pos;

    if has_host_tap {
        let ssh_deadline = Instant::now() + Duration::from_secs(25);
        let mut last_err = String::new();
        let mut ssh_stdout = None;
        let verify_cmd = "ping -c 2 192.168.5.1 && echo L2_ALPINE_SSH_OK_$(uname -s)_$(nproc)";
        while Instant::now() < ssh_deadline {
            match build_airlock_l2_alpine_ssh_command(&key_copy, verify_cmd).output() {
                Ok(out) if out.status.success() => {
                    ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                    break;
                }
                Ok(out) => {
                    last_err = String::from_utf8_lossy(&out.stderr).into_owned();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            thread::sleep(Duration::from_millis(400));
        }

        let Some(ssh_out) = ssh_stdout else {
            sess.fail(
                "airlock_linux_alpine",
                mode.as_str(),
                format!(
                    "SSH into L2 Alpine sshd (root@192.168.5.2:22 via L1 root@192.168.8.2:22) failed: {last_err}"
                ),
            );
        };
        if !ssh_out.contains("bytes from 192.168.5.1")
            || !ssh_out.contains("L2_ALPINE_SSH_OK_Linux_2")
        {
            sess.fail(
                "airlock_linux_alpine",
                mode.as_str(),
                format!("unexpected L2 Alpine SSH/ping output: {ssh_out:?}"),
            );
        }

        let _ = build_airlock_l2_alpine_ssh_command(&key_copy, "poweroff").status();
        let Some(next_pos) = wait_for_serial_from(
            &state,
            cursor,
            b"reboot: Power down",
            Duration::from_secs(20),
        ) else {
            sess.fail(
                "airlock_linux_alpine",
                mode.as_str(),
                "L2 Alpine did not emit 'reboot: Power down' after SSH poweroff",
            );
        };
        cursor = next_pos;
    } else {
        sess.stdin
            .write_all(b"\x02q")
            .expect("failed to send Ctrl-b q to L2 Alpine");
        sess.stdin.flush().expect("failed to flush Ctrl-b q");
    }

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(b"rmmod airlock && echo L1_RMMOD_AFTER_ALPINE_OK\n")
        .expect("failed to send rmmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RMMOD_AFTER_ALPINE_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "airlock_linux_alpine",
            mode.as_str(),
            "L1 shell did not resume and cleanly unload airlock.ko after L2 Alpine teardown",
        );
    }

    sess.finish_from_l1_linux("airlock_linux_alpine", mode.as_str());
}

#[derive(Debug, Clone)]
pub struct AirlockPassthroughNetArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_passthrough_net_artifacts() -> AirlockPassthroughNetArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let ssh_key = airlock.ssh_key.clone();
    let l1_template_raw = airlock.dir.join("l1-airlock-pt-net-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_template_raw, "l1-airlock-pt-net-template.raw");
        return AirlockPassthroughNetArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");

    for required in [&ssh_key, &src_alpine, &l2_bzimage] {
        assert!(
            required.is_file(),
            "missing required Airlock passthrough-net artifact '{}'",
            required.display()
        );
    }

    let stage_dir = airlock.dir.join("airlock-pt-net-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir).expect("failed to create target/airlock/airlock-pt-net-stage");

    let l2_alpine = stage_dir.join("l2-alpine.raw");
    let l2_stage = stage_dir.join("l2-ext4");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l2_alpine,
            resize_bytes: None,
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: false,
            autologin_shell_script: None,
            custom_interfaces: None,
            extra_dirs: &[],
            extra_files: &[],
        },
        &l2_stage,
    );

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_toml,
        "log_file = \"/tmp/vmm-l2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         pci = [\"00:03.0\"]\n\
         blk = [\"/opt/airlock/l2-alpine.raw\"]\n",
    )
    .expect("failed to write vm-l2.toml");

    let l1_template_raw = airlock.dir.join("l1-airlock-pt-net-template.raw");
    let l1_stage = stage_dir.join("l1-ext4");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let host_io_wasm = vmm_dir.join("vmm-io-host-wasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let io_wasm = vmm_dir.join("vmm-io.wasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(2560 * 1024 * 1024),
            ssh_priv_key: None,
            allow_tcp_forwarding: false,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: Some("auto lo\niface lo inet loopback\n"),
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &host_io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-wasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &io_wasm,
                    dst_in_guest: "/opt/airlock/vmm-io.wasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_bzimage,
                    dst_in_guest: "/opt/airlock/bzImage",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_alpine,
                    dst_in_guest: "/opt/airlock/l2-alpine.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_toml,
                    dst_in_guest: "/opt/airlock/vm-l2.toml",
                    mode_octal: 0o644,
                },
            ],
        },
        &l1_stage,
    );

    let _ = fs::remove_dir_all(&stage_dir);

    AirlockPassthroughNetArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_passthrough_net_artifacts() -> &'static AirlockPassthroughNetArtifacts {
    static AIRLOCK_PT_NET: OnceLock<AirlockPassthroughNetArtifacts> = OnceLock::new();
    AIRLOCK_PT_NET.get_or_init(build_airlock_passthrough_net_artifacts)
}

/// Sub-step `(l.5)` Scenario 5: Boots disk-backed L1 Alpine Linux (`1536M` RAM + `virtio-iommu`),
/// dynamically unbinds `0000:00:03.0` (`virtio-net` on `puff-tap`) from L1's `virtio-pci` driver
/// while L1 keeps `0000:00:02.0` (`virtio-blk`), loads `airlock.ko` (`!kvm`), launches L2 Alpine
/// Linux with `pci = ["00:03.0"]` behind L1's `iommu_paging_domain_alloc` (`virtio-iommu`),
/// connects **directly** from L0 to L2 (`root@192.168.8.2:22`, `ProxyCommand=none`), and verifies
/// clean L2 `poweroff`, IOMMU group detach, `rmmod airlock`, and L1 -> L0 shutdown.
pub fn boot_airlock_linux_passthrough_net(mode: VmmMode, tmp: &TempTestDir) {
    boot_airlock_linux_passthrough_net_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

pub fn boot_airlock_linux_passthrough_net_with_l0(l0: L0Engine, mode: VmmMode, tmp: &TempTestDir) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_passthrough_net_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-pt-net.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_launch = match mode {
        VmmMode::Cwasm => "/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml\n",
        VmmMode::Wasm => "/opt/airlock/vmm-io-host-wasm --airlock -c /opt/airlock/vm-l2.toml\n",
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: Some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"AIRLOCK_L1_READY",
        Duration::from_secs(40),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 40s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(
            b"dmesg | grep -q virtio_iommu && ! lsmod | grep -q '^kvm' && echo 0000:00:03.0 > /sys/bus/pci/devices/0000:00:03.0/driver/unbind && ! ip link show eth0 >/dev/null 2>&1 && insmod /opt/airlock/airlock.ko && echo L1_PT_NET_READY\n",
        )
        .expect("failed to send unbind + insmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_PT_NET_READY",
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            "L1 failed to unbind 0000:00:03.0 or load airlock.ko",
        );
    };
    cursor = next_pos;

    sess.stdin
        .write_all(l1_launch.as_bytes())
        .expect("failed to write L2 passthrough-net launch command to L1 stdin");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            "L2 Alpine Linux with passed-through 00:03.0 on airlock.ko did not reach 'alpine-vm login:' within 60s",
        );
    };
    cursor = next_pos;

    let ssh_deadline = Instant::now() + Duration::from_secs(25);
    let mut last_err = String::new();
    let mut ssh_stdout = None;
    let verify_cmd = "ping -c 2 192.168.8.1 && echo L2_AIRLOCK_PT_NET_OK_$(uname -s)_$(nproc)";
    while Instant::now() < ssh_deadline {
        match build_direct_alpine_ssh_command(&key_copy, verify_cmd).output() {
            Ok(out) if out.status.success() => {
                ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                break;
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }

    let Some(ssh_out) = ssh_stdout else {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            format!(
                "direct L0 -> L2 SSH (root@192.168.8.2:22 over puff-tap, ProxyCommand=none) failed: {last_err}"
            ),
        );
    };
    if !ssh_out.contains("bytes from 192.168.8.1")
        || !ssh_out.contains("L2_AIRLOCK_PT_NET_OK_Linux_2")
    {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            format!("unexpected L2 direct SSH/ping output: {ssh_out:?}"),
        );
    }

    let _ = build_direct_alpine_ssh_command(&key_copy, "poweroff").status();
    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"reboot: Power down",
        Duration::from_secs(20),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            "L2 Alpine did not emit 'reboot: Power down' after direct SSH poweroff",
        );
    };
    cursor = next_pos;

    thread::sleep(Duration::from_millis(300));
    sess.stdin
        .write_all(
            b"dmesg | grep -q 'airlock: attached passthrough PCI 0000:00:03.0' && rmmod airlock && echo L1_RMMOD_AFTER_PT_NET_OK\n",
        )
        .expect("failed to send post-L2 rmmod check to L1 shell");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RMMOD_AFTER_PT_NET_OK",
        Duration::from_secs(10),
    )
    .is_none()
    {
        sess.fail(
            "airlock_linux_passthrough_net",
            mode.as_str(),
            "L1 shell did not cleanly detach IOMMU/PCI and unload airlock.ko after L2 passthrough-net teardown",
        );
    }

    sess.finish_from_l1_linux("airlock_linux_passthrough_net", mode.as_str());
}

pub fn build_direct_motor_os_ssh_command_at(
    host_ip: &str,
    key_path: &Path,
    remote_cmd: &str,
) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("ProxyCommand=none")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("2222")
        .arg(format!("motor@{host_ip}"))
        .arg(remote_cmd);
    cmd
}

pub fn build_direct_motor_os_ssh_command(key_path: &Path, remote_cmd: &str) -> Command {
    build_direct_motor_os_ssh_command_at("192.168.4.2", key_path, remote_cmd)
}

fn pack_airlock_pt_all_initramfs(
    base_initramfs: &[u8],
    airlock_ko: &[u8],
    core_motor_cwasm: &[u8],
    mode: VmmMode,
    vmm_dir: &Path,
    vm_l2_toml: &[u8],
    clean_exit_marker: &str,
    extra_entries: &[CpioEntry<'_>],
) -> Vec<u8> {
    let (io_host_bin_name, io_mod_name) = match mode {
        VmmMode::Cwasm => ("vmm-io-host-cwasm", "vmm-io.cwasm"),
        VmmMode::Wasm => ("vmm-io-host-wasm", "vmm-io.wasm"),
    };
    let io_host_bin = fs::read(vmm_dir.join(io_host_bin_name))
        .unwrap_or_else(|e| panic!("failed to read {io_host_bin_name}: {e}"));
    let io_mod_bytes = fs::read(vmm_dir.join(io_mod_name))
        .unwrap_or_else(|e| panic!("failed to read {io_mod_name}: {e}"));

    let init_script = format!(
        "#!/bin/sh\n\
set -e\n\
mount -t proc proc /proc\n\
mount -t sysfs sysfs /sys\n\
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
dmesg -n 4 2>/dev/null || true\n\
if [ -c /dev/ttyS0 ]; then\n\
    exec < /dev/ttyS0 > /dev/ttyS0 2>&1\n\
fi\n\
mkdir -p /tmp\n\
mount -t tmpfs tmpfs /tmp\n\
dmesg | grep -q virtio_iommu\n\
! lsmod | grep -q '^kvm'\n\
case \"$(readlink /sys/bus/pci/devices/0000:00:02.0/driver)\" in */pci-stub) ;; *) exit 1 ;; esac\n\
case \"$(readlink /sys/bus/pci/devices/0000:00:03.0/driver)\" in */pci-stub) ;; *) exit 1 ;; esac\n\
! test -e /dev/vda\n\
! ip link show eth0 >/dev/null 2>&1\n\
printf '\\nAIRLOCK_PT_ALL_L1_ZERO_PCI_DEVS_OK\\n'\n\
insmod /opt/airlock/airlock.ko\n\
/opt/airlock/{io_host_bin_name} --airlock -c /opt/airlock/vm-l2.toml\n\
dmesg | grep -q 'airlock: attached passthrough PCI 0000:00:02.0'\n\
dmesg | grep -q 'airlock: attached passthrough PCI 0000:00:03.0'\n\
rmmod airlock\n\
dmesg -n 1 2>/dev/null || true\n\
printf '\\n{clean_exit_marker}\\n'\n\
sleep 1\n\
poweroff -f\n"
    );

    let io_host_cpio_path = format!("opt/airlock/{io_host_bin_name}");
    let io_mod_cpio_path = format!("opt/airlock/{io_mod_name}");

    let mut entries = vec![
        CpioEntry::Dir {
            path: "opt",
            mode: 0o755,
        },
        CpioEntry::Dir {
            path: "opt/airlock",
            mode: 0o755,
        },
        CpioEntry::File {
            path: "opt/airlock/airlock.ko",
            mode: 0o644,
            data: airlock_ko,
        },
        CpioEntry::File {
            path: &io_host_cpio_path,
            mode: 0o755,
            data: &io_host_bin,
        },
        CpioEntry::File {
            path: &io_mod_cpio_path,
            mode: 0o644,
            data: &io_mod_bytes,
        },
        CpioEntry::File {
            path: "opt/airlock/vmm-core-motor.cwasm",
            mode: 0o644,
            data: core_motor_cwasm,
        },
        CpioEntry::File {
            path: "opt/airlock/vm-l2.toml",
            mode: 0o644,
            data: vm_l2_toml,
        },
    ];
    entries.extend_from_slice(extra_entries);
    entries.push(CpioEntry::File {
        path: "init",
        mode: 0o755,
        data: init_script.as_bytes(),
    });

    append_cpio_overlay(base_initramfs, &entries)
}

#[derive(Debug, Clone)]
pub struct AirlockPassthroughAllAlpineArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_initrd_cwasm: PathBuf,
    pub l1_initrd_wasm: PathBuf,
    pub alpine_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_passthrough_all_alpine_artifacts() -> AirlockPassthroughAllAlpineArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let ssh_key = airlock.ssh_key.clone();
    let alpine_template_raw = airlock.dir.join("alpine-pt-all-template.raw");
    let l1_initrd_cwasm = airlock.dir.join("initramfs-airlock-pt-all-alpine-cwasm.cpio");
    let l1_initrd_wasm = airlock.dir.join("initramfs-airlock-pt-all-alpine-wasm.cpio");

    if vmm_prebuilt() {
        require_prebuilt_file(&alpine_template_raw, "alpine-pt-all-template.raw");
        require_prebuilt_file(&l1_initrd_cwasm, "initramfs-airlock-pt-all-alpine-cwasm.cpio");
        require_prebuilt_file(&l1_initrd_wasm, "initramfs-airlock-pt-all-alpine-wasm.cpio");
        return AirlockPassthroughAllAlpineArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_initrd_cwasm,
            l1_initrd_wasm,
            alpine_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");
    let base_initramfs_path = blobs.join("initramfs.cpio.gz");

    for required in [&ssh_key, &src_alpine, &l2_bzimage, &base_initramfs_path] {
        assert!(
            required.is_file(),
            "missing required Airlock passthrough-all Alpine artifact '{}'",
            required.display()
        );
    }

    let stage_dir = airlock.dir.join("airlock-pt-all-alpine-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/airlock/airlock-pt-all-alpine-stage");

    let alpine_template_raw = airlock.dir.join("alpine-pt-all-template.raw");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &alpine_template_raw,
            resize_bytes: None,
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: false,
            autologin_shell_script: None,
            custom_interfaces: None,
            extra_dirs: &[],
            extra_files: &[],
        },
        &stage_dir,
    );
    let _ = fs::remove_dir_all(&stage_dir);

    let base_initramfs =
        fs::read(&base_initramfs_path).expect("failed to read initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let core_motor_cwasm = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");
    let l2_bzimage_bytes = fs::read(&l2_bzimage).expect("failed to read L2 bzImage");

    let vm_l2_toml = b"log_file = \"/tmp/vmm-l2.log\"\n\
log_level = \"info\"\n\
kernel = \"/opt/airlock/bzImage\"\n\
cmd_line = \"console=ttyS0 root=/dev/vda3 rw\"\n\
num_cpus = 2\n\
mem_size = \"256M\"\n\
pci = [\"00:02.0\", \"00:03.0\"]\n\
blk = []\n";

    let extra = [CpioEntry::File {
        path: "opt/airlock/bzImage",
        mode: 0o644,
        data: &l2_bzimage_bytes,
    }];

    let cwasm_cpio = pack_airlock_pt_all_initramfs(
        &base_initramfs,
        &airlock_ko,
        &core_motor_cwasm,
        VmmMode::Cwasm,
        &vmm_dir,
        vm_l2_toml,
        "AIRLOCK_PT_ALL_ALPINE_CLEAN_EXIT",
        &extra,
    );
    let wasm_cpio = pack_airlock_pt_all_initramfs(
        &base_initramfs,
        &airlock_ko,
        &core_motor_cwasm,
        VmmMode::Wasm,
        &vmm_dir,
        vm_l2_toml,
        "AIRLOCK_PT_ALL_ALPINE_CLEAN_EXIT",
        &extra,
    );

    let l1_initrd_cwasm = airlock.dir.join("initramfs-airlock-pt-all-alpine-cwasm.cpio");
    let l1_initrd_wasm = airlock.dir.join("initramfs-airlock-pt-all-alpine-wasm.cpio");
    fs::write(&l1_initrd_cwasm, &cwasm_cpio)
        .expect("failed to write initramfs-airlock-pt-all-alpine-cwasm.cpio");
    fs::write(&l1_initrd_wasm, &wasm_cpio)
        .expect("failed to write initramfs-airlock-pt-all-alpine-wasm.cpio");

    AirlockPassthroughAllAlpineArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_initrd_cwasm,
        l1_initrd_wasm,
        alpine_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_passthrough_all_alpine_artifacts()
-> &'static AirlockPassthroughAllAlpineArtifacts {
    static AIRLOCK_PT_ALL_ALPINE: OnceLock<AirlockPassthroughAllAlpineArtifacts> = OnceLock::new();
    AIRLOCK_PT_ALL_ALPINE.get_or_init(build_airlock_passthrough_all_alpine_artifacts)
}

/// Sub-step `(l.6)` Scenario 6: Boots diskless (`initramfs`-only) L1 Linux (`pci-stub` claims
/// both `00:02.0` `virtio-blk` and `00:03.0` `virtio-net`, leaving zero L1-owned PCI endpoints),
/// loads `airlock.ko` (`!kvm`), passes ALL PCI endpoints straight through to L2 Alpine Linux
/// behind L1's `virtio-iommu` (`zero` emulated VirtIO devices -> `zero` steady-state L1 Ring-3
/// VM-exits), verifies direct L0 -> L2 SSH (`root@192.168.8.2:22`), ext4 `/dev/vda3` rootfs,
/// ICMP ping, interactive COM1 RX forwarding, and autonomous `L2 -> L1 (rmmod airlock) -> L0`
/// shutdown.
pub fn boot_airlock_linux_passthrough_all_alpine(mode: VmmMode, tmp: &TempTestDir) {
    boot_airlock_linux_passthrough_all_alpine_with_l0(L0Engine::Wasm(mode), mode, tmp);
}

pub fn boot_airlock_linux_passthrough_all_alpine_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_passthrough_all_alpine_artifacts();

    let scratch_alpine = tmp.path().join("alpine.raw");
    copy_sparse_raw(&art.alpine_template_raw, &scratch_alpine);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_initrd = match mode {
        VmmMode::Cwasm => &art.l1_initrd_cwasm,
        VmmMode::Wasm => &art.l1_initrd_wasm,
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        bzimage: &art.l1_bzimage,
        initramfs: Some(l1_initrd),
        cmd_line: "console=ttyS0 loglevel=4 rdinit=/init pci-stub.ids=1af4:1042,1af4:1041,1af4:1044",
        iommu: true,
        chv_rng: false,
        disk_raw: Some(&scratch_alpine),
        tap_if_name: Some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(
        &state,
        0,
        b"alpine-vm login:",
        Duration::from_secs(60),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            "L2 Alpine Linux booting from passed-through 00:02.0 + 00:03.0 on airlock.ko did not reach 'alpine-vm login:' within 60s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if boot_txt.contains("iommu_setup_default_domain") {
            sess.fail(
                "airlock_linux_passthrough_all_alpine",
                mode.as_str(),
                "unexpected VIOT/IOMMU default domain warning during L1 boot",
            );
        }
        if !boot_txt.contains("AIRLOCK_PT_ALL_L1_ZERO_PCI_DEVS_OK") {
            sess.fail(
                "airlock_linux_passthrough_all_alpine",
                mode.as_str(),
                "missing AIRLOCK_PT_ALL_L1_ZERO_PCI_DEVS_OK marker from initramfs-only L1",
            );
        }
    }

    let ssh_deadline = Instant::now() + Duration::from_secs(25);
    let mut last_err = String::new();
    let mut ssh_stdout = None;
    let verify_cmd =
        "ping -c 2 192.168.8.1 && test -b /dev/vda3 && df -T / && echo L2_AIRLOCK_PT_ALL_ALPINE_OK_$(uname -s)_$(nproc)";
    while Instant::now() < ssh_deadline {
        match build_direct_alpine_ssh_command(&key_copy, verify_cmd).output() {
            Ok(out) if out.status.success() => {
                ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                break;
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }

    let Some(ssh_out) = ssh_stdout else {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            format!(
                "direct L0 -> L2 SSH (root@192.168.8.2:22 over passed-through 00:03.0) failed: {last_err}"
            ),
        );
    };
    if !ssh_out.contains("bytes from 192.168.8.1")
        || !ssh_out.contains("ext4")
        || !ssh_out.contains("L2_AIRLOCK_PT_ALL_ALPINE_OK_Linux_2")
    {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            format!("unexpected L2 direct SSH/df/ping output: {ssh_out:?}"),
        );
    }

    sess.stdin
        .write_all(b"\r")
        .expect("failed to send CR over COM1 to L2 ttyS0");
    sess.stdin.flush().expect("failed to flush CR over COM1");
    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"alpine-vm login:",
        Duration::from_secs(10),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            "interactive COM1 RX forwarding (L0 -> L1 -> L2 ttyS0) did not echo login prompt",
        );
    };
    cursor = next_pos;

    let _ = build_direct_alpine_ssh_command(&key_copy, "poweroff").status();
    if wait_for_serial_from(&state, cursor, b"reboot: Power down", Duration::from_secs(20))
        .is_none()
    {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            "L2 Alpine did not emit 'reboot: Power down' after direct SSH poweroff",
        );
    }

    let shutdown_deadline = Instant::now() + Duration::from_secs(20);
    let exit_status = loop {
        match sess.guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                sess.guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= shutdown_deadline => break None,
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let Some(status) = exit_status else {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            "L1/L0 did not shut down autonomously within 20s after L2 poweroff",
        );
    };
    if !status.success() {
        sess.fail(
            "airlock_linux_passthrough_all_alpine",
            mode.as_str(),
            format!("L0 exited with non-zero status: {status}"),
        );
    }

    drop(sess.stdin);
    let _ = sess.stdout_handle.join();
    let _ = sess.stderr_handle.join();
    let serial_bytes = sess.state.0.lock().unwrap().buf.clone();
    let full_serial = String::from_utf8_lossy(&serial_bytes);
    assert!(
        full_serial.contains("AIRLOCK_PT_ALL_ALPINE_CLEAN_EXIT"),
        "missing L1 rmmod+clean-exit marker in serial output:\n{full_serial}"
    );
}

#[derive(Debug, Clone)]
pub struct AirlockPassthroughAllMotorOsArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_initrd_cwasm: PathBuf,
    pub l1_initrd_wasm: PathBuf,
    pub motor_template_raw: PathBuf,
    pub motor_puff_tap_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_passthrough_all_motor_os_artifacts() -> AirlockPassthroughAllMotorOsArtifacts {
    let airlock = ensure_linux_airlock_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let moto_dir = motor_os_release_dir();
    let ssh_key = moto_dir.join("test.key");
    let motor_template_raw = airlock.dir.join("motor-os-pt-all-template.raw");
    let motor_puff_tap_template_raw = airlock.dir.join("motor-os-pt-all-puff-tap-template.raw");
    let l1_initrd_cwasm = airlock
        .dir
        .join("initramfs-airlock-pt-all-motor-os-cwasm.cpio");
    let l1_initrd_wasm = airlock
        .dir
        .join("initramfs-airlock-pt-all-motor-os-wasm.cpio");

    if vmm_prebuilt() {
        require_prebuilt_file(&ssh_key, "Motor OS test.key");
        require_prebuilt_file(&motor_template_raw, "motor-os-pt-all-template.raw");
        require_prebuilt_file(
            &motor_puff_tap_template_raw,
            "motor-os-pt-all-puff-tap-template.raw",
        );
        require_prebuilt_file(
            &l1_initrd_cwasm,
            "initramfs-airlock-pt-all-motor-os-cwasm.cpio",
        );
        require_prebuilt_file(
            &l1_initrd_wasm,
            "initramfs-airlock-pt-all-motor-os-wasm.cpio",
        );
        return AirlockPassthroughAllMotorOsArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_initrd_cwasm,
            l1_initrd_wasm,
            motor_template_raw,
            motor_puff_tap_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let stock_kloader = moto_dir.join("kloader");
    let stock_initrd = moto_dir.join("initrd");
    let base_initramfs_path = blobs.join("initramfs.cpio.gz");

    for required in [
        &imager,
        &qcow2,
        &stock_kloader,
        &stock_initrd,
        &ssh_key,
        &base_initramfs_path,
    ] {
        assert!(
            required.is_file(),
            "missing required Airlock passthrough-all Motor OS artifact '{}'",
            required.display()
        );
    }

    let motor_template_raw = airlock.dir.join("motor-os-pt-all-template.raw");
    let _ = fs::remove_file(&motor_template_raw);
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            motor_template_raw.to_str().unwrap(),
            "--size",
            "256M",
        ],
    );

    let motor_puff_tap_template_raw = airlock.dir.join("motor-os-pt-all-puff-tap-template.raw");
    let _ = fs::remove_file(&motor_puff_tap_template_raw);
    copy_sparse_raw(&motor_template_raw, &motor_puff_tap_template_raw);
    let puff_net_toml = airlock.dir.join("motor-os-pt-all-puff-sys-net.toml");
    fs::write(
        &puff_net_toml,
        "auto_icmp_echo_reply = true\n\
         loopback = true\n\
         max_icmp_error_rate = 200\n\
         max_rst_rate = 200\n\
         max_syn_cookie_rate = 1000\n\n\
         [devices.net0]\n\
         mac = \"a4:a1:c2:00:00:01\"\n\
         cidrs = [\"192.168.8.2/24\"]\n\
         dns_servers = [\"8.8.8.8\"]\n\n\
         [[devices.net0.routes]]\n\
         ip_network = \"0.0.0.0/0\"\n\
         gateway = \"192.168.8.1\"\n",
    )
    .expect("failed to write motor-os-pt-all-puff-sys-net.toml");
    run_imager(
        &imager,
        &[
            "put",
            motor_puff_tap_template_raw.to_str().unwrap(),
            puff_net_toml.to_str().unwrap(),
            "/system/cfg/sys-net.toml",
        ],
    );
    let _ = fs::remove_file(&puff_net_toml);

    let base_initramfs =
        fs::read(&base_initramfs_path).expect("failed to read initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let core_motor_cwasm = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");
    let kloader_bytes = fs::read(&stock_kloader).expect("failed to read Motor OS kloader");
    let moto_initrd_bytes = fs::read(&stock_initrd).expect("failed to read Motor OS initrd");

    let vm_l2_toml = b"log_file = \"/tmp/vmm-l2.log\"\n\
log_level = \"info\"\n\
pvh = \"/opt/airlock/kloader\"\n\
initramfs = \"/opt/airlock/initrd\"\n\
cmd_line = \"system-tty\"\n\
num_cpus = 2\n\
mem_size = \"256M\"\n\
pci = [\"00:02.0\", \"00:03.0\"]\n\
blk = []\n";

    let extra = [
        CpioEntry::File {
            path: "opt/airlock/kloader",
            mode: 0o644,
            data: &kloader_bytes,
        },
        CpioEntry::File {
            path: "opt/airlock/initrd",
            mode: 0o644,
            data: &moto_initrd_bytes,
        },
    ];

    let cwasm_cpio = pack_airlock_pt_all_initramfs(
        &base_initramfs,
        &airlock_ko,
        &core_motor_cwasm,
        VmmMode::Cwasm,
        &vmm_dir,
        vm_l2_toml,
        "AIRLOCK_PT_ALL_MOTO_CLEAN_EXIT",
        &extra,
    );
    let wasm_cpio = pack_airlock_pt_all_initramfs(
        &base_initramfs,
        &airlock_ko,
        &core_motor_cwasm,
        VmmMode::Wasm,
        &vmm_dir,
        vm_l2_toml,
        "AIRLOCK_PT_ALL_MOTO_CLEAN_EXIT",
        &extra,
    );

    let l1_initrd_cwasm = airlock
        .dir
        .join("initramfs-airlock-pt-all-motor-os-cwasm.cpio");
    let l1_initrd_wasm = airlock
        .dir
        .join("initramfs-airlock-pt-all-motor-os-wasm.cpio");
    fs::write(&l1_initrd_cwasm, &cwasm_cpio)
        .expect("failed to write initramfs-airlock-pt-all-motor-os-cwasm.cpio");
    fs::write(&l1_initrd_wasm, &wasm_cpio)
        .expect("failed to write initramfs-airlock-pt-all-motor-os-wasm.cpio");

    AirlockPassthroughAllMotorOsArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_initrd_cwasm,
        l1_initrd_wasm,
        motor_template_raw,
        motor_puff_tap_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_passthrough_all_motor_os_artifacts()
-> &'static AirlockPassthroughAllMotorOsArtifacts {
    static AIRLOCK_PT_ALL_MOTO: OnceLock<AirlockPassthroughAllMotorOsArtifacts> = OnceLock::new();
    AIRLOCK_PT_ALL_MOTO.get_or_init(build_airlock_passthrough_all_motor_os_artifacts)
}

/// Sub-step `(l.6)` Scenario 7: Boots diskless (`initramfs`-only) L1 Linux (`pci-stub` claims
/// both `00:02.0` `virtio-blk` `motor-os.raw` and `00:03.0` `virtio-net`, leaving zero
/// L1-owned PCI endpoints), loads `airlock.ko` (`!kvm`), passes ALL PCI endpoints straight
/// through to L2 Motor OS behind L1's `virtio-iommu` (`zero` emulated VirtIO devices -> `zero`
/// steady-state L1 Ring-3 VM-exits), verifies interactive COM1 + ICMP ping, direct L0 -> L2
/// `russhd` SSH, and autonomous `L2 -> L1 (rmmod airlock) -> L0` shutdown.
pub fn boot_airlock_linux_passthrough_all_motor_os(
    mode: VmmMode,
    tmp: &TempTestDir,
    tap_if_name: &str,
) {
    boot_airlock_linux_passthrough_all_motor_os_with_l0(
        L0Engine::Wasm(mode),
        mode,
        tmp,
        tap_if_name,
    );
}

pub fn boot_airlock_linux_passthrough_all_motor_os_with_l0(
    l0: L0Engine,
    mode: VmmMode,
    tmp: &TempTestDir,
    tap_if_name: &str,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_passthrough_all_motor_os_artifacts();

    let (src_template, gw_ip, guest_ip) = if tap_if_name == "puff-tap" {
        (
            &art.motor_puff_tap_template_raw,
            "192.168.8.1",
            "192.168.8.2",
        )
    } else {
        (&art.motor_template_raw, "192.168.4.1", "192.168.4.2")
    };

    let scratch_motor = tmp.path().join("motor-os.raw");
    copy_sparse_raw(src_template, &scratch_motor);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy Motor OS SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let l1_initrd = match mode {
        VmmMode::Cwasm => &art.l1_initrd_cwasm,
        VmmMode::Wasm => &art.l1_initrd_wasm,
    };

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        bzimage: &art.l1_bzimage,
        initramfs: Some(l1_initrd),
        cmd_line: "console=ttyS0 loglevel=4 rdinit=/init pci-stub.ids=1af4:1042,1af4:1041,1af4:1044",
        iommu: true,
        chv_rng: false,
        disk_raw: Some(&scratch_motor),
        tap_if_name: Some(tap_if_name),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_motor_rush_from(&state, 0, Duration::from_secs(60)) else {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            "L2 Motor OS booting from passed-through 00:02.0 + 00:03.0 on airlock.ko did not reach rush within 60s",
        );
    };

    {
        let serial_snap = state.0.lock().unwrap().buf.clone();
        let boot_txt = String::from_utf8_lossy(&serial_snap);
        if boot_txt.contains("iommu_setup_default_domain") {
            sess.fail(
                "airlock_linux_passthrough_all_motor_os",
                mode.as_str(),
                "unexpected VIOT/IOMMU default domain warning during L1 boot",
            );
        }
        if !boot_txt.contains("AIRLOCK_PT_ALL_L1_ZERO_PCI_DEVS_OK") {
            sess.fail(
                "airlock_linux_passthrough_all_motor_os",
                mode.as_str(),
                "missing AIRLOCK_PT_ALL_L1_ZERO_PCI_DEVS_OK marker from initramfs-only L1",
            );
        }
    }

    thread::sleep(Duration::from_millis(300));
    let ping_cmd = format!("ping -c 2 {gw_ip}\r");
    let expected_pong = format!("bytes from {gw_ip}");
    sess.stdin
        .write_all(ping_cmd.as_bytes())
        .expect("failed to send ping command to L2 Motor OS console");
    sess.stdin.flush().expect("failed to flush L2 ping command");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        expected_pong.as_bytes(),
        Duration::from_secs(15),
    ) else {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            format!(
                "L2 Motor OS failed to receive ICMP echo reply from host {tap_if_name} ({gw_ip}) over passed-through 00:03.0"
            ),
        );
    };
    cursor = next_pos;

    let ssh_deadline = Instant::now() + Duration::from_secs(25);
    let mut last_err = String::new();
    let mut ssh_stdout = None;
    let verify_cmd = "echo L2_AIRLOCK_PT_ALL_MOTO_OK_$(uname -s)_$(nproc)";
    while Instant::now() < ssh_deadline {
        match build_direct_motor_os_ssh_command_at(guest_ip, &key_copy, verify_cmd).output() {
            Ok(out) if out.status.success() => {
                ssh_stdout = Some(String::from_utf8_lossy(&out.stdout).into_owned());
                break;
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }

    let Some(ssh_out) = ssh_stdout else {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            format!(
                "direct L0 -> L2 Motor OS russhd SSH (motor@{guest_ip}:2222 over passed-through 00:03.0) failed: {last_err}"
            ),
        );
    };
    if !ssh_out.contains("L2_AIRLOCK_PT_ALL_MOTO_OK_Motor OS_2") {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            format!("unexpected L2 Motor OS direct SSH output: {ssh_out:?}"),
        );
    }

    let _ = build_direct_motor_os_ssh_command_at(guest_ip, &key_copy, "shutdown").status();
    if wait_for_serial_from(&state, cursor, b"vm_exit: bye.", Duration::from_secs(15)).is_none() {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            "L2 Motor OS did not emit 'vm_exit: bye.' after direct SSH shutdown",
        );
    }

    let shutdown_deadline = Instant::now() + Duration::from_secs(20);
    let exit_status = loop {
        match sess.guard.child.try_wait().expect("try_wait failed") {
            Some(status) => {
                sess.guard.armed = false;
                break Some(status);
            }
            None if Instant::now() >= shutdown_deadline => break None,
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let Some(status) = exit_status else {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            "L1/L0 did not shut down autonomously within 20s after L2 Motor OS shutdown",
        );
    };
    if !status.success() {
        sess.fail(
            "airlock_linux_passthrough_all_motor_os",
            mode.as_str(),
            format!("L0 exited with non-zero status: {status}"),
        );
    }

    drop(sess.stdin);
    let _ = sess.stdout_handle.join();
    let _ = sess.stderr_handle.join();
    let serial_bytes = sess.state.0.lock().unwrap().buf.clone();
    let full_serial = String::from_utf8_lossy(&serial_bytes);
    assert!(
        full_serial.contains("AIRLOCK_PT_ALL_MOTO_CLEAN_EXIT"),
        "missing L1 rmmod+clean-exit marker in serial output:\n{full_serial}"
    );
}

#[derive(Debug, Clone)]
pub(crate) struct AirlockBaseArtifacts {
    #[allow(dead_code)]
    pub(crate) dir: PathBuf,
    pub(crate) bzimage: PathBuf,
    pub(crate) airlock_ko: PathBuf,
    #[allow(dead_code)]
    pub(crate) ssh_key: PathBuf,
}

pub(crate) fn ensure_airlock_base_artifacts() -> &'static AirlockBaseArtifacts {
    static BASE: OnceLock<AirlockBaseArtifacts> = OnceLock::new();
    BASE.get_or_init(|| {
        let _ = ensure_vmm_artifacts();
        let root = repo_root();
        let out_dir = root.join("target/airlock");
        let bzimage = out_dir.join("bzImage");
        let airlock_ko = out_dir.join("airlock.ko");
        let ssh_key = out_dir.join("id_ed25519");

        if vmm_prebuilt() {
            require_prebuilt_file(&bzimage, "airlock bzImage");
            require_prebuilt_file(&airlock_ko, "airlock.ko");
            require_prebuilt_file(&ssh_key, "airlock id_ed25519");
            return AirlockBaseArtifacts {
                dir: out_dir,
                bzimage,
                airlock_ko,
                ssh_key,
            };
        }

        let kvm_present = ["irqbypass.ko", "kvm.ko", "kvm-amd.ko", "kvm-intel.ko"]
            .iter()
            .all(|name| out_dir.join(name).is_file());
        if kvm_present {
            let full = ensure_linux_airlock_artifacts();
            return AirlockBaseArtifacts {
                dir: full.dir.clone(),
                bzimage: full.bzimage.clone(),
                airlock_ko: full.airlock_ko.clone(),
                ssh_key: full.ssh_key.clone(),
            };
        }

        let build_script = root.join("vmm-core-kmod/build.sh");
        let mut cmd = Command::new(&build_script);
        clear_host_rustup_env(&mut cmd);
        let status = cmd
            .status()
            .unwrap_or_else(|e| panic!("failed to execute '{}': {e}", build_script.display()));
        assert!(status.success(), "vmm-core-kmod/build.sh failed");

        for artifact in [&bzimage, &airlock_ko, &ssh_key] {
            assert!(
                artifact.is_file(),
                "expected Linux airlock base artifact '{}' missing",
                artifact.display()
            );
        }
        AirlockBaseArtifacts {
            dir: out_dir,
            bzimage,
            airlock_ko,
            ssh_key,
        }
    })
}

fn file_fingerprint(path: &Path) -> String {
    let meta = fs::metadata(path)
        .unwrap_or_else(|e| panic!("failed to stat '{}': {e}", path.display()));
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());
    format!("{}:{}:{}", path.display(), meta.len(), mtime)
}

struct AirlockL1InitrdSpec<'a> {
    test_name: &'a str,
    l0: L0Engine,
    tmp: &'a TempTestDir,
    num_cpus: u32,
    mem_size: &'a str,
    bzimage: &'a Path,
    initrd_path: &'a Path,
    timeout: Duration,
}

fn spawn_airlock_l1_initrd(spec: &AirlockL1InitrdSpec<'_>) -> String {
    let cmdline = "console=ttyS0 rdinit=/init";
    match spec.l0 {
        L0Engine::Wasm(mode) => {
            let cfg = format!(
                "kernel = \"{}\"\n\
                 initramfs = \"{}\"\n\
                 cmd_line = \"{cmdline}\"\n\
                 num_cpus = {}\n\
                 mem_size = \"{}\"\n\
                 iommu = true\n\
                 blk = []\n",
                spec.bzimage.display(),
                spec.initrd_path.display(),
                spec.num_cpus,
                spec.mem_size,
            );
            boot_until_autonomous_exit(spec.test_name, mode, spec.tmp, &cfg, spec.timeout)
        }
        L0Engine::Chv => boot_chv_until_autonomous_exit(
            spec.test_name,
            spec.tmp,
            spec.num_cpus,
            spec.mem_size,
            spec.bzimage,
            spec.initrd_path,
            cmdline,
            spec.timeout,
        ),
    }
}

fn build_airlock_l2_alpine_ssh_command_at(
    guest_ip: &str,
    key_path: &Path,
    remote_cmd: &str,
) -> Command {
    let proxy = format!(
        "ssh -F /dev/null -o ProxyCommand=none -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
         -o ConnectTimeout=10 -i {} -W %h:%p -p 22 root@192.168.8.2",
        key_path.display()
    );
    let mut cmd = Command::new("ssh");
    cmd.arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg(format!("ProxyCommand={proxy}"))
        .arg("-i")
        .arg(key_path)
        .arg("-p")
        .arg("22")
        .arg(format!("root@{guest_ip}"))
        .arg(remote_cmd);
    cmd
}

fn run_ssh_command_with_retry(
    mut build_cmd: impl FnMut() -> Command,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match build_cmd().output() {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(out) => {
                last_err = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        thread::sleep(Duration::from_millis(400));
    }
    Err(last_err)
}

/// Scenario 1: Boots initramfs-only L1 (`4` vCPU, `1024M`, `virtio-iommu`), loads `airlock.ko`
/// (`!kvm`), and runs 4 sequential waves of 2 concurrent `test-guest` VMs (8 total VMs,
/// 16 vCPU ASIDs allocated, wrapping past nested `nasid = 8` >2x).
pub fn boot_airlock_linux_two_concurrent_test_guests_with_l0(l0: L0Engine, tmp: &TempTestDir) {
    let airlock = ensure_airlock_base_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let guest = ensure_test_guest_artifacts();
    let blobs = linux_blobs_dir();

    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let io_host_bin =
        fs::read(vmm_dir.join("vmm-io-host-cwasm")).expect("failed to read vmm-io-host-cwasm");
    let io_mod_bytes = fs::read(vmm_dir.join("vmm-io.cwasm")).expect("failed to read vmm-io.cwasm");
    let core_motor_cwasm =
        fs::read(vmm_dir.join("vmm-core-motor.cwasm")).expect("failed to read vmm-core-motor.cwasm");
    let kloader_bytes = fs::read(&guest.kloader).expect("failed to read test-guest kloader");
    let l2_initrd_bytes = fs::read(&guest.initrd).expect("failed to read initrd-test-guest");

    let init_script = "\
#!/bin/sh
set -e
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /tmp
mount -t tmpfs tmpfs /tmp
dmesg | grep -q virtio_iommu
! lsmod | grep -q '^kvm'
insmod /lib/modules/airlock.ko
dmesg -n 4 2>/dev/null || true

for w in 1 2 3 4; do
    cat > \"/tmp/vm-w${w}-a.toml\" <<EOF
log_file = \"/tmp/vmm-w${w}-a.log\"
log_level = \"info\"
pvh = \"/opt/airlock/kloader\"
initramfs = \"/opt/airlock/initrd-test-guest\"
cmd_line = \"test-guest-w${w}-a\"
num_cpus = 2
mem_size = \"128M\"
blk = []
EOF
    cat > \"/tmp/vm-w${w}-b.toml\" <<EOF
log_file = \"/tmp/vmm-w${w}-b.log\"
log_level = \"info\"
pvh = \"/opt/airlock/kloader\"
initramfs = \"/opt/airlock/initrd-test-guest\"
cmd_line = \"test-guest-w${w}-b\"
num_cpus = 2
mem_size = \"128M\"
blk = []
EOF
    /opt/airlock/vmm-io-host-cwasm --airlock -c \"/tmp/vm-w${w}-a.toml\" < /dev/null > \"/tmp/w${w}-a.out\" 2>&1 &
    pid_a=$!
    /opt/airlock/vmm-io-host-cwasm --airlock -c \"/tmp/vm-w${w}-b.toml\" < /dev/null > \"/tmp/w${w}-b.out\" 2>&1 &
    pid_b=$!
    wait \"$pid_a\" || { echo \"W${w}_A_FAILED\"; cat \"/tmp/w${w}-a.out\" \"/tmp/vmm-w${w}-a.log\" 2>/dev/null || true; exit 1; }
    wait \"$pid_b\" || { echo \"W${w}_B_FAILED\"; cat \"/tmp/w${w}-b.out\" \"/tmp/vmm-w${w}-b.log\" 2>/dev/null || true; exit 1; }

    for tag in a b; do
        out=\"/tmp/w${w}-${tag}.out\"
        grep -q \"test-guest: ok\" \"$out\" || { echo \"MISSING_OK_W${w}_${tag}\"; cat \"$out\"; exit 1; }
        grep -q \"cpus=2\" \"$out\" || { echo \"MISSING_CPUS_W${w}_${tag}\"; cat \"$out\"; exit 1; }
        grep -q \"cmd=\\\"test-guest-w${w}-${tag}\\\"\" \"$out\" || { echo \"MISSING_CMD_W${w}_${tag}\"; cat \"$out\"; exit 1; }
        grep -q \"vm_exit: bye.\" \"$out\" || { echo \"MISSING_BYE_W${w}_${tag}\"; cat \"$out\"; exit 1; }
    done
    echo \"AIRLOCK_TWO_TEST_GUEST_WAVE_${w}_OK\"
done

rmmod airlock
dmesg | grep 'airlock:' || true
echo \"AIRLOCK_TWO_TEST_GUESTS_ALL_OK\"
usleep 100000
poweroff -f
";

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir { path: "lib", mode: 0o755 },
            CpioEntry::Dir { path: "lib/modules", mode: 0o755 },
            CpioEntry::Dir { path: "opt", mode: 0o755 },
            CpioEntry::Dir { path: "opt/airlock", mode: 0o755 },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io-host-cwasm",
                mode: 0o755,
                data: &io_host_bin,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io.cwasm",
                mode: 0o644,
                data: &io_mod_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/kloader",
                mode: 0o644,
                data: &kloader_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/initrd-test-guest",
                mode: 0o644,
                data: &l2_initrd_bytes,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let initrd_path = tmp.path().join("initramfs-airlock-two-test-guests.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write overlay initramfs");

    let serial = spawn_airlock_l1_initrd(&AirlockL1InitrdSpec {
        test_name: "airlock_two_concurrent_test_guests",
        l0,
        tmp,
        num_cpus: 4,
        mem_size: "1024M",
        bzimage: &airlock.bzimage,
        initrd_path: &initrd_path,
        timeout: Duration::from_secs(90),
    });

    assert!(
        !serial.contains("iommu_setup_default_domain"),
        "[airlock_two_concurrent_test_guests (l0={})] unexpected VIOT/IOMMU default domain warning:\n{serial}",
        l0.as_str(),
    );
    for expected in [
        "AIRLOCK_TWO_TEST_GUEST_WAVE_1_OK",
        "AIRLOCK_TWO_TEST_GUEST_WAVE_2_OK",
        "AIRLOCK_TWO_TEST_GUEST_WAVE_3_OK",
        "AIRLOCK_TWO_TEST_GUEST_WAVE_4_OK",
        "AIRLOCK_TWO_TEST_GUESTS_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[airlock_two_concurrent_test_guests (l0={})] missing {expected:?} in serial output:\n{serial}",
            l0.as_str(),
        );
    }
}

/// Scenario 2: Boots initramfs-only L1 (`4` vCPU, `1536M`, `virtio-iommu`), loads `airlock.ko`
/// (`!kvm`), launches two concurrent nested Linux `bzImage` + BusyBox `initramfs` VMs over
/// FIFOs, verifies simultaneous kthread existence, runs parallel workloads inside both L2 shells,
/// cleanly powers off both VMs, unloads `airlock.ko`, and powers off L1.
pub fn boot_airlock_linux_two_concurrent_initrd_with_l0(l0: L0Engine, tmp: &TempTestDir) {
    let airlock = ensure_airlock_base_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let blobs = linux_blobs_dir();

    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let l2_bzimage = fs::read(blobs.join("bzImage")).expect("failed to read .deps/guest-images/bzImage");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let io_host_bin =
        fs::read(vmm_dir.join("vmm-io-host-cwasm")).expect("failed to read vmm-io-host-cwasm");
    let io_mod_bytes = fs::read(vmm_dir.join("vmm-io.cwasm")).expect("failed to read vmm-io.cwasm");
    let core_motor_cwasm =
        fs::read(vmm_dir.join("vmm-core-motor.cwasm")).expect("failed to read vmm-core-motor.cwasm");

    let vm_l2_1_toml = b"log_file = \"/tmp/vmm-l2-1.log\"\n\
log_level = \"info\"\n\
kernel = \"/opt/airlock/bzImage\"\n\
initramfs = \"/opt/airlock/initramfs.cpio.gz\"\n\
cmd_line = \"console=ttyS0 rdinit=/init quiet\"\n\
num_cpus = 2\n\
mem_size = \"256M\"\n\
blk = []\n";

    let vm_l2_2_toml = b"log_file = \"/tmp/vmm-l2-2.log\"\n\
log_level = \"info\"\n\
kernel = \"/opt/airlock/bzImage\"\n\
initramfs = \"/opt/airlock/initramfs.cpio.gz\"\n\
cmd_line = \"console=ttyS0 rdinit=/init quiet\"\n\
num_cpus = 2\n\
mem_size = \"256M\"\n\
blk = []\n";

    let init_script = "\
#!/bin/sh
set -e
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /tmp
mount -t tmpfs tmpfs /tmp
dmesg | grep -q virtio_iommu
! lsmod | grep -q '^kvm'
insmod /lib/modules/airlock.ko
dmesg -n 4 2>/dev/null || true

mkfifo /tmp/vm1.in /tmp/vm2.in
exec 3<>/tmp/vm1.in
exec 4<>/tmp/vm2.in

/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2-1.toml <&3 > /tmp/vm1.out 2>&1 &
pid1=$!
/opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2-2.toml <&4 > /tmp/vm2.out 2>&1 &
pid2=$!

ready=0
i=0
while [ \"$i\" -lt 450 ]; do
    if grep -q \"BusyBox initramfs booted successfully in WASM VMM!\" /tmp/vm1.out 2>/dev/null \
        && grep -q \"BusyBox initramfs booted successfully in WASM VMM!\" /tmp/vm2.out 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 \"$pid1\" 2>/dev/null || ! kill -0 \"$pid2\" 2>/dev/null; then
        echo \"EARLY_EXIT_INITRD\"
        cat /tmp/vm1.out /tmp/vm2.out /tmp/vmm-l2-1.log /tmp/vmm-l2-2.log 2>/dev/null || true
        exit 1
    fi
    usleep 100000
    i=$((i + 1))
done
[ \"$ready\" -eq 1 ] || { echo \"TIMEOUT_INITRD\"; cat /tmp/vm1.out /tmp/vm2.out 2>/dev/null || true; exit 1; }

kill -0 \"$pid1\"
kill -0 \"$pid2\"
comms=\"$(cat /proc/[0-9]*/comm 2>/dev/null || true)\"
printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/1-'
printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/2-'
printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/1$'
printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/2$'
echo \"AIRLOCK_TWO_INITRD_OVERLAP_OK\"

usleep 300000
printf 'dd if=/dev/zero bs=1M count=8 2>/dev/null | md5sum; echo L2_CONCURRENT_VM1_OK_$(uname -s)_$(nproc); poweroff -f\\n' >&3
printf 'dd if=/dev/zero bs=1M count=8 2>/dev/null | md5sum; echo L2_CONCURRENT_VM2_OK_$(uname -s)_$(nproc); poweroff -f\\n' >&4

wait \"$pid1\" || { echo \"VM1_WAIT_FAIL\"; cat /tmp/vm1.out /tmp/vmm-l2-1.log 2>/dev/null || true; exit 1; }
wait \"$pid2\" || { echo \"VM2_WAIT_FAIL\"; cat /tmp/vm2.out /tmp/vmm-l2-2.log 2>/dev/null || true; exit 1; }
exec 3>&- 4>&-

grep -q \"L2_CONCURRENT_VM1_OK_Linux_2\" /tmp/vm1.out || { echo \"MISSING_VM1_MARKER\"; cat /tmp/vm1.out; exit 1; }
grep -q \"L2_CONCURRENT_VM2_OK_Linux_2\" /tmp/vm2.out || { echo \"MISSING_VM2_MARKER\"; cat /tmp/vm2.out; exit 1; }
grep -q \"reboot: Power down\" /tmp/vm1.out || { echo \"MISSING_VM1_POWERDOWN\"; cat /tmp/vm1.out; exit 1; }
grep -q \"reboot: Power down\" /tmp/vm2.out || { echo \"MISSING_VM2_POWERDOWN\"; cat /tmp/vm2.out; exit 1; }

rmmod airlock
dmesg | grep 'airlock:' || true
echo \"AIRLOCK_TWO_INITRD_ALL_OK\"
usleep 100000
poweroff -f
";

    let overlay_initramfs = append_cpio_overlay(
        &base_initramfs,
        &[
            CpioEntry::Dir { path: "lib", mode: 0o755 },
            CpioEntry::Dir { path: "lib/modules", mode: 0o755 },
            CpioEntry::Dir { path: "opt", mode: 0o755 },
            CpioEntry::Dir { path: "opt/airlock", mode: 0o755 },
            CpioEntry::File {
                path: "lib/modules/airlock.ko",
                mode: 0o644,
                data: &airlock_ko,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io-host-cwasm",
                mode: 0o755,
                data: &io_host_bin,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-io.cwasm",
                mode: 0o644,
                data: &io_mod_bytes,
            },
            CpioEntry::File {
                path: "opt/airlock/vmm-core-motor.cwasm",
                mode: 0o644,
                data: &core_motor_cwasm,
            },
            CpioEntry::File {
                path: "opt/airlock/bzImage",
                mode: 0o644,
                data: &l2_bzimage,
            },
            CpioEntry::File {
                path: "opt/airlock/initramfs.cpio.gz",
                mode: 0o644,
                data: &base_initramfs,
            },
            CpioEntry::File {
                path: "opt/airlock/vm-l2-1.toml",
                mode: 0o644,
                data: vm_l2_1_toml,
            },
            CpioEntry::File {
                path: "opt/airlock/vm-l2-2.toml",
                mode: 0o644,
                data: vm_l2_2_toml,
            },
            CpioEntry::File {
                path: "init",
                mode: 0o755,
                data: init_script.as_bytes(),
            },
        ],
    );

    let initrd_path = tmp.path().join("initramfs-airlock-two-initrd.cpio");
    fs::write(&initrd_path, &overlay_initramfs).expect("failed to write overlay initramfs");

    let serial = spawn_airlock_l1_initrd(&AirlockL1InitrdSpec {
        test_name: "airlock_two_concurrent_initrd",
        l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        bzimage: &airlock.bzimage,
        initrd_path: &initrd_path,
        timeout: Duration::from_secs(120),
    });

    assert!(
        !serial.contains("iommu_setup_default_domain"),
        "[airlock_two_concurrent_initrd (l0={})] unexpected VIOT/IOMMU default domain warning:\n{serial}",
        l0.as_str(),
    );
    for expected in [
        "AIRLOCK_TWO_INITRD_OVERLAP_OK",
        "AIRLOCK_TWO_INITRD_ALL_OK",
    ] {
        assert!(
            serial.contains(expected),
            "[airlock_two_concurrent_initrd (l0={})] missing {expected:?} in serial output:\n{serial}",
            l0.as_str(),
        );
    }
}

#[derive(Debug, Clone)]
pub struct AirlockTwoAlpineArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_two_alpine_artifacts() -> AirlockTwoAlpineArtifacts {
    let airlock = ensure_airlock_base_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let ssh_key = airlock.ssh_key.clone();
    let l1_template_raw = airlock.dir.join("l1-airlock-two-alpine-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(&l1_template_raw, "l1-airlock-two-alpine-template.raw");
        return AirlockTwoAlpineArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    for required in [
        &ssh_key,
        &src_alpine,
        &l2_bzimage,
        &host_io_cwasm,
        &io_cwasm,
        &core_motor_cwasm,
    ] {
        assert!(
            required.is_file(),
            "missing required Airlock two-Alpine artifact '{}'",
            required.display()
        );
    }

    let stamp_path = airlock.dir.join("l1-airlock-two-alpine-template.stamp");
    let expected_stamp = [
        "v1",
        &file_fingerprint(&airlock.airlock_ko),
        &file_fingerprint(&host_io_cwasm),
        &file_fingerprint(&io_cwasm),
        &file_fingerprint(&core_motor_cwasm),
        &file_fingerprint(&l2_bzimage),
        &file_fingerprint(&src_alpine),
        &file_fingerprint(&ssh_key),
    ]
    .join("\n");

    if l1_template_raw.is_file()
        && fs::read_to_string(&stamp_path).ok().as_deref() == Some(expected_stamp.as_str())
    {
        return AirlockTwoAlpineArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let stage_dir = airlock.dir.join("airlock-two-alpine-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/airlock/airlock-two-alpine-stage");

    let mut l2_disks = Vec::with_capacity(2);
    for (idx, ip) in ["192.168.5.2/24", "192.168.6.2/24"].iter().enumerate() {
        let vm_num = idx + 1;
        let gw = format!("192.168.{}.1", 4 + vm_num);
        let l2_raw = stage_dir.join(format!("l2-alpine-{vm_num}.raw"));
        let l2_stage = stage_dir.join(format!("l2-ext4-{vm_num}"));
        let ifaces = format!(
            "auto lo\n\
             iface lo inet loopback\n\n\
             auto eth0\n\
             iface eth0 inet static\n\
                 address {ip}\n\
                 gateway {gw}\n"
        );
        stage_alpine_raw(
            &AlpineStageSpec {
                src_alpine_raw: &src_alpine,
                dst_alpine_raw: &l2_raw,
                resize_bytes: None,
                ssh_priv_key: Some(&ssh_key),
                allow_tcp_forwarding: false,
                autologin_shell_script: None,
                custom_interfaces: Some(&ifaces),
                extra_dirs: &[],
                extra_files: &[],
            },
            &l2_stage,
        );
        l2_disks.push(l2_raw);
    }

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_1_toml = stage_dir.join("vm-l2-1.toml");
    fs::write(
        &vm_l2_1_toml,
        "log_file = \"/tmp/vmm-l2-1.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw quiet\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/opt/airlock/l2-alpine-1.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:02\"\n\
         mtu = 1500\n\
         if_name = \"tap0:192.168.5.1/24\"\n",
    )
    .expect("failed to write vm-l2-1.toml");

    let vm_l2_2_toml = stage_dir.join("vm-l2-2.toml");
    fs::write(
        &vm_l2_2_toml,
        "log_file = \"/tmp/vmm-l2-2.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw quiet\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = [\"/opt/airlock/l2-alpine-2.raw\"]\n\n\
         [net.dev0]\n\
         mac = \"a4:a1:c2:00:00:03\"\n\
         mtu = 1500\n\
         if_name = \"tap1:192.168.6.1/24\"\n",
    )
    .expect("failed to write vm-l2-2.toml");

    let launch_two_sh = stage_dir.join("launch-two.sh");
    fs::write(
        &launch_two_sh,
        "#!/bin/sh\n\
         set -e\n\
         dmesg | grep -q virtio_iommu\n\
         ! lsmod | grep -q '^kvm'\n\
         insmod /opt/airlock/airlock.ko\n\
         rm -f /tmp/l2-1.pid /tmp/l2-2.pid /tmp/l2-1.rc /tmp/l2-2.rc /tmp/l2-1.serial /tmp/l2-2.serial\n\
         ( /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2-1.toml < /dev/null > /tmp/l2-1.serial 2>&1; echo $? > /tmp/l2-1.rc.tmp && mv /tmp/l2-1.rc.tmp /tmp/l2-1.rc ) &\n\
         pid1=$!\n\
         ( /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2-2.toml < /dev/null > /tmp/l2-2.serial 2>&1; echo $? > /tmp/l2-2.rc.tmp && mv /tmp/l2-2.rc.tmp /tmp/l2-2.rc ) &\n\
         pid2=$!\n\
         echo \"$pid1\" > /tmp/l2-1.pid\n\
         echo \"$pid2\" > /tmp/l2-2.pid\n\
         ready=0\n\
         i=0\n\
         while [ \"$i\" -lt 600 ]; do\n\
             if grep -q \"alpine-vm login:\" /tmp/l2-1.serial 2>/dev/null \\\n\
                 && grep -q \"alpine-vm login:\" /tmp/l2-2.serial 2>/dev/null; then\n\
                 ready=1\n\
                 break\n\
             fi\n\
             if ! kill -0 \"$pid1\" 2>/dev/null || ! kill -0 \"$pid2\" 2>/dev/null; then\n\
                 echo \"L2_ALPINE_EARLY_EXIT\"\n\
                 cat /tmp/l2-1.serial /tmp/l2-2.serial /tmp/vmm-l2-1.log /tmp/vmm-l2-2.log 2>/dev/null || true\n\
                 exit 1\n\
             fi\n\
             usleep 100000\n\
             i=$((i + 1))\n\
         done\n\
         [ \"$ready\" -eq 1 ] || { echo \"L2_ALPINE_TIMEOUT\"; cat /tmp/l2-1.serial /tmp/l2-2.serial 2>/dev/null || true; exit 1; }\n\
         kill -0 \"$pid1\"\n\
         kill -0 \"$pid2\"\n\
         comms=\"$(cat /proc/[0-9]*/comm 2>/dev/null || true)\"\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/1-'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/2-'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/1$'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/2$'\n\
         ping -c 2 192.168.5.2\n\
         ping -c 2 192.168.6.2\n\
         echo \"L1_TWO_ALPINE_READY\"\n",
    )
    .expect("failed to write launch-two.sh");

    let l1_no_net_verify_sh = stage_dir.join("verify-two-local.sh");
    fs::write(
        &l1_no_net_verify_sh,
        "#!/bin/sh\n\
         set -e\n\
         run_ssh() {\n\
             ip=\"$1\"; cmd=\"$2\"; t=0\n\
             while [ \"$t\" -lt 50 ]; do\n\
                 if out=\"$(ssh -F /dev/null -o ProxyCommand=none -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i /opt/airlock/id_ed25519 \"root@$ip\" \"$cmd\" 2>/dev/null)\"; then\n\
                     printf '%s\\n' \"$out\"\n\
                     return 0\n\
                 fi\n\
                 usleep 400000\n\
                 t=$((t + 1))\n\
             done\n\
             return 1\n\
         }\n\
         o1=\"$(run_ssh 192.168.5.2 'echo VM1_ISOLATED > /root/vm_id.txt && echo NPROC=$(nproc) && ip -4 addr show eth0 && ping -c 2 192.168.5.1')\"\n\
         o2=\"$(run_ssh 192.168.6.2 'echo VM2_ISOLATED > /root/vm_id.txt && echo NPROC=$(nproc) && ip -4 addr show eth0 && ping -c 2 192.168.6.1')\"\n\
         printf '%s\\n' \"$o1\" | grep -q 'NPROC=2'\n\
         printf '%s\\n' \"$o1\" | grep -q '192.168.5.2'\n\
         printf '%s\\n' \"$o1\" | grep -q 'bytes from 192.168.5.1'\n\
         printf '%s\\n' \"$o2\" | grep -q 'NPROC=2'\n\
         printf '%s\\n' \"$o2\" | grep -q '192.168.6.2'\n\
         printf '%s\\n' \"$o2\" | grep -q 'bytes from 192.168.6.1'\n\
         [ \"$(run_ssh 192.168.5.2 'cat /root/vm_id.txt')\" = \"VM1_ISOLATED\" ]\n\
         [ \"$(run_ssh 192.168.6.2 'cat /root/vm_id.txt')\" = \"VM2_ISOLATED\" ]\n\
         run_ssh 192.168.5.2 'poweroff' || true\n\
         run_ssh 192.168.6.2 'poweroff' || true\n\
         echo \"L1_LOCAL_SSH_TWO_OK\"\n",
    )
    .expect("failed to write verify-two-local.sh");

    let finish_two_sh = stage_dir.join("finish-two.sh");
    fs::write(
        &finish_two_sh,
        "#!/bin/sh\n\
         set -e\n\
         i=0\n\
         while [ ! -f /tmp/l2-1.rc ] || [ ! -f /tmp/l2-2.rc ]; do\n\
             [ \"$i\" -lt 300 ] || { echo \"L2_WAIT_EXIT_TIMEOUT\"; cat /tmp/l2-1.serial /tmp/l2-2.serial 2>/dev/null || true; exit 1; }\n\
             usleep 100000\n\
             i=$((i + 1))\n\
         done\n\
         [ \"$(cat /tmp/l2-1.rc)\" = \"0\" ] || { echo \"L2_1_BAD_RC=$(cat /tmp/l2-1.rc)\"; cat /tmp/l2-1.serial /tmp/vmm-l2-1.log; exit 1; }\n\
         [ \"$(cat /tmp/l2-2.rc)\" = \"0\" ] || { echo \"L2_2_BAD_RC=$(cat /tmp/l2-2.rc)\"; cat /tmp/l2-2.serial /tmp/vmm-l2-2.log; exit 1; }\n\
         grep -q \"reboot: Power down\" /tmp/l2-1.serial\n\
         grep -q \"reboot: Power down\" /tmp/l2-2.serial\n\
         rmmod airlock\n\
         echo \"L1_TWO_ALPINE_CLEAN_EXIT\"\n",
    )
    .expect("failed to write finish-two.sh");

    let l1_stage = stage_dir.join("l1-ext4");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(3584 * 1024 * 1024),
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: true,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: None,
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_bzimage,
                    dst_in_guest: "/opt/airlock/bzImage",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &ssh_key,
                    dst_in_guest: "/opt/airlock/id_ed25519",
                    mode_octal: 0o600,
                },
                AlpineStageFile {
                    src: &l2_disks[0],
                    dst_in_guest: "/opt/airlock/l2-alpine-1.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_disks[1],
                    dst_in_guest: "/opt/airlock/l2-alpine-2.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_1_toml,
                    dst_in_guest: "/opt/airlock/vm-l2-1.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_2_toml,
                    dst_in_guest: "/opt/airlock/vm-l2-2.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &launch_two_sh,
                    dst_in_guest: "/opt/airlock/launch-two.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &l1_no_net_verify_sh,
                    dst_in_guest: "/opt/airlock/verify-two-local.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &finish_two_sh,
                    dst_in_guest: "/opt/airlock/finish-two.sh",
                    mode_octal: 0o755,
                },
            ],
        },
        &l1_stage,
    );

    fs::write(&stamp_path, &expected_stamp)
        .expect("failed to write l1-airlock-two-alpine-template.stamp");
    let _ = fs::remove_dir_all(&stage_dir);

    AirlockTwoAlpineArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_two_alpine_artifacts() -> &'static AirlockTwoAlpineArtifacts {
    static AIRLOCK_TWO_ALPINE: OnceLock<AirlockTwoAlpineArtifacts> = OnceLock::new();
    AIRLOCK_TWO_ALPINE.get_or_init(build_airlock_two_alpine_artifacts)
}

/// Scenario 3: Boots disk-backed L1 Alpine Linux (`4` vCPU, `2048M`, `virtio-iommu`, `3584 MiB`),
/// loads `airlock.ko` (`!kvm`), launches two full Alpine Linux VMs concurrently on `tap0:192.168.5.1/24`
/// and `tap1:192.168.6.1/24`, verifies simultaneous `ping`, SSH, and disk/RAM isolation, shuts down
/// both VMs cleanly, unloads `airlock.ko`, and powers off L1.
pub fn boot_airlock_linux_two_concurrent_alpine_with_l0(
    l0: L0Engine,
    tmp: &TempTestDir,
    has_host_tap: bool,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_two_alpine_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-two-alpine.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "2048M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: has_host_tap.then_some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(&state, 0, b"AIRLOCK_L1_READY", Duration::from_secs(45))
    else {
        sess.fail(
            "airlock_two_concurrent_alpine",
            "cwasm",
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 45s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(b"/opt/airlock/launch-two.sh\n")
        .expect("failed to send launch-two.sh to L1");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_TWO_ALPINE_READY",
        Duration::from_secs(90),
    ) else {
        sess.fail(
            "airlock_two_concurrent_alpine",
            "cwasm",
            "L1 failed to boot and verify both concurrent L2 Alpine VMs within 90s",
        );
    };
    cursor = next_pos;

    if has_host_tap {
        let verify_vm1 =
            "echo VM1_ISOLATED > /root/vm_id.txt && echo NPROC=$(nproc) && ip -4 addr show eth0 && ping -c 2 192.168.5.1";
        let verify_vm2 =
            "echo VM2_ISOLATED > /root/vm_id.txt && echo NPROC=$(nproc) && ip -4 addr show eth0 && ping -c 2 192.168.6.1";

        let (res1, res2) = thread::scope(|s| {
            let h1 = s.spawn(|| {
                run_ssh_command_with_retry(
                    || build_airlock_l2_alpine_ssh_command_at("192.168.5.2", &key_copy, verify_vm1),
                    Duration::from_secs(30),
                )
            });
            let h2 = s.spawn(|| {
                run_ssh_command_with_retry(
                    || build_airlock_l2_alpine_ssh_command_at("192.168.6.2", &key_copy, verify_vm2),
                    Duration::from_secs(30),
                )
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });

        let dump_l1_diag = |sess: &mut L0Session, cursor: usize| {
            let _ = sess.stdin.write_all(
                b"echo ===L1_DIAG_START===; ping -c 1 192.168.5.2; ping -c 1 192.168.6.2; ps; tail -n 30 /tmp/vmm-l2-1.log /tmp/vmm-l2-2.log 2>/dev/null; dmesg | tail -n 30; echo ===L1_DIAG_END===\n",
            );
            let _ = sess.stdin.flush();
            let _ = wait_for_serial_from(&state, cursor, b"===L1_DIAG_END===", Duration::from_secs(10));
        };

        let out1 = match res1 {
            Ok(o) => o,
            Err(e) => {
                dump_l1_diag(&mut sess, cursor);
                sess.fail(
                    "airlock_two_concurrent_alpine",
                    "cwasm",
                    format!("simultaneous SSH into L2 VM1 (192.168.5.2) failed: {e}"),
                );
            }
        };
        let out2 = match res2 {
            Ok(o) => o,
            Err(e) => {
                dump_l1_diag(&mut sess, cursor);
                sess.fail(
                    "airlock_two_concurrent_alpine",
                    "cwasm",
                    format!("simultaneous SSH into L2 VM2 (192.168.6.2) failed: {e}"),
                );
            }
        };
        if !out1.contains("NPROC=2")
            || !out1.contains("192.168.5.2")
            || !out1.contains("bytes from 192.168.5.1")
        {
            sess.fail(
                "airlock_two_concurrent_alpine",
                "cwasm",
                format!("unexpected L2 VM1 SSH output: {out1:?}"),
            );
        }
        if !out2.contains("NPROC=2")
            || !out2.contains("192.168.6.2")
            || !out2.contains("bytes from 192.168.6.1")
        {
            sess.fail(
                "airlock_two_concurrent_alpine",
                "cwasm",
                format!("unexpected L2 VM2 SSH output: {out2:?}"),
            );
        }

        let (id1, id2) = thread::scope(|s| {
            let h1 = s.spawn(|| {
                run_ssh_command_with_retry(
                    || {
                        build_airlock_l2_alpine_ssh_command_at(
                            "192.168.5.2",
                            &key_copy,
                            "cat /root/vm_id.txt",
                        )
                    },
                    Duration::from_secs(20),
                )
            });
            let h2 = s.spawn(|| {
                run_ssh_command_with_retry(
                    || {
                        build_airlock_l2_alpine_ssh_command_at(
                            "192.168.6.2",
                            &key_copy,
                            "cat /root/vm_id.txt",
                        )
                    },
                    Duration::from_secs(20),
                )
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        let id1_str = id1.as_ref().ok().map(|s| s.trim().to_string());
        let id2_str = id2.as_ref().ok().map(|s| s.trim().to_string());
        if id1_str.as_deref() != Some("VM1_ISOLATED") || id2_str.as_deref() != Some("VM2_ISOLATED") {
            dump_l1_diag(&mut sess, cursor);
            sess.fail(
                "airlock_two_concurrent_alpine",
                "cwasm",
                format!("disk/RAM isolation marker mismatch: vm1={id1:?} vm2={id2:?}"),
            );
        }

        thread::scope(|s| {
            s.spawn(|| {
                let _ = build_airlock_l2_alpine_ssh_command_at("192.168.5.2", &key_copy, "poweroff")
                    .status();
            });
            s.spawn(|| {
                let _ = build_airlock_l2_alpine_ssh_command_at("192.168.6.2", &key_copy, "poweroff")
                    .status();
            });
        });
    } else {
        sess.stdin
            .write_all(b"/opt/airlock/verify-two-local.sh\n")
            .expect("failed to send verify-two-local.sh to L1");
        sess.stdin.flush().expect("failed to flush L1 stdin");

        let Some(next_pos) = wait_for_serial_from(
            &state,
            cursor,
            b"L1_LOCAL_SSH_TWO_OK",
            Duration::from_secs(60),
        ) else {
            sess.fail(
                "airlock_two_concurrent_alpine",
                "cwasm",
                "L1 local SSH verification for both Alpine VMs failed in VMM_TEST_NO_NET mode",
            );
        };
        cursor = next_pos;
    }

    sess.stdin
        .write_all(b"/opt/airlock/finish-two.sh\n")
        .expect("failed to send finish-two.sh to L1");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_TWO_ALPINE_CLEAN_EXIT",
        Duration::from_secs(40),
    )
    .is_none()
    {
        sess.fail(
            "airlock_two_concurrent_alpine",
            "cwasm",
            "L1 failed to wait for both L2 Alpine VMs and unload airlock.ko",
        );
    }

    sess.finish_from_l1_linux("airlock_two_concurrent_alpine", "cwasm");
}

#[derive(Debug, Clone)]
pub struct AirlockConcurrentPtInitrdArtifacts {
    pub l1_bzimage: PathBuf,
    pub l1_template_raw: PathBuf,
    pub ssh_key: PathBuf,
}

fn build_airlock_concurrent_pt_initrd_artifacts() -> AirlockConcurrentPtInitrdArtifacts {
    let airlock = ensure_airlock_base_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let ssh_key = airlock.ssh_key.clone();
    let l1_template_raw = airlock
        .dir
        .join("l1-airlock-concurrent-pt-initrd-template.raw");

    if vmm_prebuilt() {
        require_prebuilt_file(
            &l1_template_raw,
            "l1-airlock-concurrent-pt-initrd-template.raw",
        );
        return AirlockConcurrentPtInitrdArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let blobs = linux_blobs_dir();
    let src_alpine = blobs.join("alpine.raw");
    let l2_bzimage = blobs.join("bzImage");
    let l2_initramfs = blobs.join("initramfs.cpio.gz");
    let host_io_cwasm = vmm_dir.join("vmm-io-host-cwasm");
    let io_cwasm = vmm_dir.join("vmm-io.cwasm");
    let core_motor_cwasm = vmm_dir.join("vmm-core-motor.cwasm");

    for required in [
        &ssh_key,
        &src_alpine,
        &l2_bzimage,
        &l2_initramfs,
        &host_io_cwasm,
        &io_cwasm,
        &core_motor_cwasm,
    ] {
        assert!(
            required.is_file(),
            "missing required Airlock concurrent pt+initrd artifact '{}'",
            required.display()
        );
    }

    let stamp_path = airlock
        .dir
        .join("l1-airlock-concurrent-pt-initrd-template.stamp");
    let expected_stamp = [
        "v1",
        &file_fingerprint(&airlock.airlock_ko),
        &file_fingerprint(&host_io_cwasm),
        &file_fingerprint(&io_cwasm),
        &file_fingerprint(&core_motor_cwasm),
        &file_fingerprint(&l2_bzimage),
        &file_fingerprint(&l2_initramfs),
        &file_fingerprint(&src_alpine),
        &file_fingerprint(&ssh_key),
    ]
    .join("\n");

    if l1_template_raw.is_file()
        && fs::read_to_string(&stamp_path).ok().as_deref() == Some(expected_stamp.as_str())
    {
        return AirlockConcurrentPtInitrdArtifacts {
            l1_bzimage: airlock.bzimage.clone(),
            l1_template_raw,
            ssh_key,
        };
    }

    let stage_dir = airlock.dir.join("airlock-concurrent-pt-initrd-stage");
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .expect("failed to create target/airlock/airlock-concurrent-pt-initrd-stage");

    let l2_alpine = stage_dir.join("l2-alpine.raw");
    let l2_stage = stage_dir.join("l2-ext4");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l2_alpine,
            resize_bytes: None,
            ssh_priv_key: Some(&ssh_key),
            allow_tcp_forwarding: false,
            autologin_shell_script: None,
            custom_interfaces: None,
            extra_dirs: &[],
            extra_files: &[],
        },
        &l2_stage,
    );

    let l1_shell = stage_dir.join("l1-shell.sh");
    fs::write(
        &l1_shell,
        "#!/bin/sh\n\
         export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
         echo \"AIRLOCK_L1_READY\"\n\
         cd /opt/airlock 2>/dev/null || true\n\
         exec /bin/sh\n",
    )
    .expect("failed to write l1-shell.sh");

    let vm_l2_pt_toml = stage_dir.join("vm-l2.toml");
    fs::write(
        &vm_l2_pt_toml,
        "log_file = \"/tmp/vmm-l2-pt.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         cmd_line = \"console=ttyS0 root=/dev/vda3 rw quiet\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         pci = [\"00:03.0\"]\n\
         blk = [\"/opt/airlock/l2-alpine.raw\"]\n",
    )
    .expect("failed to write vm-l2.toml");

    let vm_l2_initrd_toml = stage_dir.join("vm-l2-initrd.toml");
    fs::write(
        &vm_l2_initrd_toml,
        "log_file = \"/tmp/vmm-l2-initrd.log\"\n\
         log_level = \"info\"\n\
         kernel = \"/opt/airlock/bzImage\"\n\
         initramfs = \"/opt/airlock/initramfs.cpio.gz\"\n\
         cmd_line = \"console=ttyS0 rdinit=/init quiet\"\n\
         num_cpus = 2\n\
         mem_size = \"256M\"\n\
         blk = []\n",
    )
    .expect("failed to write vm-l2-initrd.toml");

    let launch_pt_initrd_sh = stage_dir.join("launch-pt-initrd.sh");
    fs::write(
        &launch_pt_initrd_sh,
        "#!/bin/sh\n\
         set -e\n\
         dmesg | grep -q virtio_iommu\n\
         ! lsmod | grep -q '^kvm'\n\
         if [ -e /sys/bus/pci/devices/0000:00:03.0/driver ] && ! readlink /sys/bus/pci/devices/0000:00:03.0/driver | grep -q pci-stub; then\n\
             echo 0000:00:03.0 > /sys/bus/pci/devices/0000:00:03.0/driver/unbind\n\
         fi\n\
         ! ip link show eth0 >/dev/null 2>&1\n\
         insmod /opt/airlock/airlock.ko\n\
         rm -f /tmp/vm2.in /tmp/vm1.rc /tmp/vm2.rc /tmp/vm1.out /tmp/vm2.out\n\
         mkfifo /tmp/vm2.in\n\
         exec 4<>/tmp/vm2.in\n\
         ( /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2.toml < /dev/null > /tmp/vm1.out 2>&1; echo $? > /tmp/vm1.rc.tmp && mv /tmp/vm1.rc.tmp /tmp/vm1.rc ) &\n\
         pid1=$!\n\
         ( /opt/airlock/vmm-io-host-cwasm --airlock -c /opt/airlock/vm-l2-initrd.toml <&4 > /tmp/vm2.out 2>&1; echo $? > /tmp/vm2.rc.tmp && mv /tmp/vm2.rc.tmp /tmp/vm2.rc ) &\n\
         pid2=$!\n\
         ready=0\n\
         i=0\n\
         while [ \"$i\" -lt 600 ]; do\n\
             if grep -q \"alpine-vm login:\" /tmp/vm1.out 2>/dev/null \\\n\
                 && grep -q \"BusyBox initramfs booted successfully in WASM VMM!\" /tmp/vm2.out 2>/dev/null; then\n\
                 ready=1\n\
                 break\n\
             fi\n\
             if ! kill -0 \"$pid1\" 2>/dev/null || ! kill -0 \"$pid2\" 2>/dev/null; then\n\
                 echo \"PT_INITRD_EARLY_EXIT\"\n\
                 cat /tmp/vm1.out /tmp/vm2.out /tmp/vmm-l2-pt.log /tmp/vmm-l2-initrd.log 2>/dev/null || true\n\
                 exit 1\n\
             fi\n\
             usleep 100000\n\
             i=$((i + 1))\n\
         done\n\
         [ \"$ready\" -eq 1 ] || { echo \"PT_INITRD_TIMEOUT\"; cat /tmp/vm1.out /tmp/vm2.out 2>/dev/null || true; exit 1; }\n\
         kill -0 \"$pid1\"\n\
         kill -0 \"$pid2\"\n\
         comms=\"$(cat /proc/[0-9]*/comm 2>/dev/null || true)\"\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/1-'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-vcpu/2-'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/1$'\n\
         printf '%s\\n' \"$comms\" | grep -q '^airlock-rx/2$'\n\
         echo \"AIRLOCK_PT_PLUS_INITRD_OVERLAP_OK\"\n\
         usleep 300000\n\
         printf 'dd if=/dev/zero bs=1M count=8 2>/dev/null | md5sum; echo L2_INITRD_CONCURRENT_OK_$(uname -s)_$(nproc)\\n' >&4\n\
         j=0\n\
         while ! grep -q \"L2_INITRD_CONCURRENT_OK_Linux_2\" /tmp/vm2.out 2>/dev/null; do\n\
             [ \"$j\" -lt 200 ] || { echo \"INITRD_CMD_TIMEOUT\"; cat /tmp/vm2.out 2>/dev/null || true; exit 1; }\n\
             usleep 100000\n\
             j=$((j + 1))\n\
         done\n\
         echo \"L1_INITRD_WORKLOAD_OK\"\n",
    )
    .expect("failed to write launch-pt-initrd.sh");

    let finish_pt_initrd_sh = stage_dir.join("finish-pt-initrd.sh");
    fs::write(
        &finish_pt_initrd_sh,
        "#!/bin/sh\n\
         set -e\n\
         printf 'poweroff -f\\n' > /tmp/vm2.in\n\
         i=0\n\
         while [ ! -f /tmp/vm1.rc ] || [ ! -f /tmp/vm2.rc ]; do\n\
             [ \"$i\" -lt 300 ] || { echo \"PT_INITRD_EXIT_TIMEOUT\"; cat /tmp/vm1.out /tmp/vm2.out 2>/dev/null || true; exit 1; }\n\
             usleep 100000\n\
             i=$((i + 1))\n\
         done\n\
         [ \"$(cat /tmp/vm1.rc)\" = \"0\" ] || { echo \"VM1_BAD_RC=$(cat /tmp/vm1.rc)\"; cat /tmp/vm1.out /tmp/vmm-l2-pt.log; exit 1; }\n\
         [ \"$(cat /tmp/vm2.rc)\" = \"0\" ] || { echo \"VM2_BAD_RC=$(cat /tmp/vm2.rc)\"; cat /tmp/vm2.out /tmp/vmm-l2-initrd.log; exit 1; }\n\
         grep -q \"reboot: Power down\" /tmp/vm1.out\n\
         grep -q \"reboot: Power down\" /tmp/vm2.out\n\
         dmesg | grep -q 'airlock: attached passthrough PCI 0000:00:03.0'\n\
         rmmod airlock\n\
         echo \"L1_RMMOD_AFTER_PT_INITRD_OK\"\n",
    )
    .expect("failed to write finish-pt-initrd.sh");

    let l1_stage = stage_dir.join("l1-ext4");
    stage_alpine_raw(
        &AlpineStageSpec {
            src_alpine_raw: &src_alpine,
            dst_alpine_raw: &l1_template_raw,
            resize_bytes: Some(2560 * 1024 * 1024),
            ssh_priv_key: None,
            allow_tcp_forwarding: false,
            autologin_shell_script: Some("/opt/airlock/l1-shell.sh"),
            custom_interfaces: Some("auto lo\niface lo inet loopback\n"),
            extra_dirs: &["/opt", "/opt/airlock"],
            extra_files: &[
                AlpineStageFile {
                    src: &l1_shell,
                    dst_in_guest: "/opt/airlock/l1-shell.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &airlock.airlock_ko,
                    dst_in_guest: "/opt/airlock/airlock.ko",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &host_io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io-host-cwasm",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &io_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-io.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &core_motor_cwasm,
                    dst_in_guest: "/opt/airlock/vmm-core-motor.cwasm",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_bzimage,
                    dst_in_guest: "/opt/airlock/bzImage",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_initramfs,
                    dst_in_guest: "/opt/airlock/initramfs.cpio.gz",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &l2_alpine,
                    dst_in_guest: "/opt/airlock/l2-alpine.raw",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_pt_toml,
                    dst_in_guest: "/opt/airlock/vm-l2.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &vm_l2_initrd_toml,
                    dst_in_guest: "/opt/airlock/vm-l2-initrd.toml",
                    mode_octal: 0o644,
                },
                AlpineStageFile {
                    src: &launch_pt_initrd_sh,
                    dst_in_guest: "/opt/airlock/launch-pt-initrd.sh",
                    mode_octal: 0o755,
                },
                AlpineStageFile {
                    src: &finish_pt_initrd_sh,
                    dst_in_guest: "/opt/airlock/finish-pt-initrd.sh",
                    mode_octal: 0o755,
                },
            ],
        },
        &l1_stage,
    );

    fs::write(&stamp_path, &expected_stamp)
        .expect("failed to write l1-airlock-concurrent-pt-initrd-template.stamp");
    let _ = fs::remove_dir_all(&stage_dir);

    AirlockConcurrentPtInitrdArtifacts {
        l1_bzimage: airlock.bzimage.clone(),
        l1_template_raw,
        ssh_key,
    }
}

pub fn ensure_airlock_concurrent_pt_initrd_artifacts()
-> &'static AirlockConcurrentPtInitrdArtifacts {
    static AIRLOCK_PT_INITRD: OnceLock<AirlockConcurrentPtInitrdArtifacts> = OnceLock::new();
    AIRLOCK_PT_INITRD.get_or_init(build_airlock_concurrent_pt_initrd_artifacts)
}

/// Scenario 4: Boots disk-backed L1 Alpine Linux (`4` vCPU, `1536M`, `virtio-iommu`,
/// `pci-stub.ids=1af4:1041`), loads `airlock.ko` (`!kvm`), and runs VM 1 (Alpine with
/// passed-through `00:03.0` `virtio-net` over MSI-X + IOMMU) concurrently with VM 2 (emulated
/// Linux `bzImage` + `initramfs`), verifying simultaneous direct L0 -> VM1 SSH and VM2 shell
/// execution, clean shutdowns, `rmmod airlock`, and L1 -> L0 ACPI S5 shutdown.
pub fn boot_airlock_linux_concurrent_passthrough_and_initrd_with_l0(
    l0: L0Engine,
    tmp: &TempTestDir,
) {
    if matches!(l0, L0Engine::Wasm(_)) {
        let _ = ensure_vmm_artifacts();
    }
    let art = ensure_airlock_concurrent_pt_initrd_artifacts();

    let l1_disk = tmp.path().join("l1-airlock-pt-initrd.raw");
    copy_sparse_raw(&art.l1_template_raw, &l1_disk);

    let key_copy = tmp.path().join("test.key");
    fs::copy(&art.ssh_key, &key_copy).expect("failed to copy SSH test.key");
    fs::set_permissions(&key_copy, fs::Permissions::from_mode(0o600))
        .expect("failed to chmod 0600 test.key");

    let mut sess = L0Session::spawn_linux(&L0LinuxLaunchSpec {
        engine: l0,
        tmp,
        num_cpus: 4,
        mem_size: "1536M",
        bzimage: &art.l1_bzimage,
        initramfs: None,
        cmd_line: "console=ttyS0 root=/dev/vda3 rw pci-stub.ids=1af4:1041",
        iommu: true,
        chv_rng: true,
        disk_raw: Some(&l1_disk),
        tap_if_name: Some("puff-tap"),
    });
    let state = Arc::clone(&sess.state);

    let Some(mut cursor) = wait_for_serial_from(&state, 0, b"AIRLOCK_L1_READY", Duration::from_secs(45))
    else {
        sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            "L1 Alpine Linux did not reach AIRLOCK_L1_READY within 45s",
        );
    };

    thread::sleep(Duration::from_millis(200));
    sess.stdin
        .write_all(b"/opt/airlock/launch-pt-initrd.sh\n")
        .expect("failed to send launch-pt-initrd.sh to L1");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"AIRLOCK_PT_PLUS_INITRD_OVERLAP_OK",
        Duration::from_secs(90),
    ) else {
        sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            "L1 failed to bring up both passthrough VM1 and initrd VM2 concurrently within 90s",
        );
    };
    cursor = next_pos;

    let verify_pt =
        "ping -c 2 192.168.8.1 && test -b /dev/vda3 && echo L2_PT_CONCURRENT_OK_$(uname -s)_$(nproc)";
    let ssh_out = match run_ssh_command_with_retry(
        || build_direct_alpine_ssh_command(&key_copy, verify_pt),
        Duration::from_secs(30),
    ) {
        Ok(o) => o,
        Err(e) => sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            format!("direct L0 -> VM1 SSH (root@192.168.8.2:22) failed: {e}"),
        ),
    };
    if !ssh_out.contains("bytes from 192.168.8.1") || !ssh_out.contains("L2_PT_CONCURRENT_OK_Linux_2")
    {
        sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            format!("unexpected direct VM1 SSH output: {ssh_out:?}"),
        );
    }

    let Some(next_pos) = wait_for_serial_from(
        &state,
        cursor,
        b"L1_INITRD_WORKLOAD_OK",
        Duration::from_secs(30),
    ) else {
        sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            "concurrent VM2 initrd did not complete L2_INITRD_CONCURRENT_OK_Linux_2 within 30s",
        );
    };
    cursor = next_pos;

    let _ = build_direct_alpine_ssh_command(&key_copy, "poweroff").status();

    sess.stdin
        .write_all(b"/opt/airlock/finish-pt-initrd.sh\n")
        .expect("failed to send finish-pt-initrd.sh to L1");
    sess.stdin.flush().expect("failed to flush L1 stdin");

    if wait_for_serial_from(
        &state,
        cursor,
        b"L1_RMMOD_AFTER_PT_INITRD_OK",
        Duration::from_secs(40),
    )
    .is_none()
    {
        sess.fail(
            "airlock_concurrent_pt_initrd",
            "cwasm",
            "L1 shell did not cleanly shut down both VMs and unload airlock.ko",
        );
    }

    sess.finish_from_l1_linux("airlock_concurrent_pt_initrd", "cwasm");
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn test_pack_test_guest_initrd_header_and_alignment() {
        let fake_elf = b"\x7fELFtest-init-payload";
        let image = pack_test_guest_initrd(fake_elf);

        assert!(image.len() > 4096);
        assert_eq!(image.len(), 4096 + fake_elf.len());

        let magic = u32::from_le_bytes(image[0..4].try_into().unwrap());
        let kloader_start = u32::from_le_bytes(image[4..8].try_into().unwrap());
        let kloader_end = u32::from_le_bytes(image[8..12].try_into().unwrap());
        let kernel_start = u32::from_le_bytes(image[12..16].try_into().unwrap());
        let kernel_end = u32::from_le_bytes(image[16..20].try_into().unwrap());
        let sys_io_start = u32::from_le_bytes(image[20..24].try_into().unwrap());
        let sys_io_end = u32::from_le_bytes(image[24..28].try_into().unwrap());

        assert_eq!(magic, INITRD_HEADER_MAGIC);
        assert_eq!(kloader_start, 0);
        assert_eq!(kloader_end, 0);
        assert_eq!(kernel_start, 0);
        assert_eq!(kernel_end, 0);
        assert_eq!(sys_io_start, INITRD_SYS_IO_START);
        assert_eq!(sys_io_start % 4096, 0);
        assert_eq!(sys_io_end as usize, image.len());
        assert!(image[28..4096].iter().all(|&b| b == 0));
        assert_eq!(&image[4096..], fake_elf);
    }

    #[test]
    fn test_pack_passthrough_initrd_bundle_layout() {
        let fake_elf = b"\x7fELFtest-init-elf";
        let fake_toml = b"kernel = \"bzImage\"\nnum_cpus = 2\nmem_size = \"256M\"\npci = [\"00:02.0\"]\n";
        let fake_cwasm = b"CWASM_PAYLOAD";
        let fake_kernel = b"BZIMAGE_PAYLOAD_1234";
        let image = pack_passthrough_initrd(fake_elf, fake_toml, fake_cwasm, fake_kernel, &[]);

        assert_eq!(image.len() % 4096, 0);
        let sys_io_start = u32::from_le_bytes(image[20..24].try_into().unwrap()) as usize;
        let sys_io_end = u32::from_le_bytes(image[24..28].try_into().unwrap()) as usize;
        assert_eq!(sys_io_start, 4096);
        assert_eq!(sys_io_end, 4096 + fake_elf.len());

        let bundle_off = sys_io_end.next_multiple_of(4096);
        assert_eq!(bundle_off, 8192);
        assert_eq!(&image[bundle_off..bundle_off + 8], b"MVMMBNDL");
        let ver = u32::from_le_bytes(image[bundle_off + 8..bundle_off + 12].try_into().unwrap());
        assert_eq!(ver, INITRD_BUNDLE_VERSION);
        let toml_len =
            u64::from_le_bytes(image[bundle_off + 16..bundle_off + 24].try_into().unwrap())
                as usize;
        let cwasm_len =
            u64::from_le_bytes(image[bundle_off + 24..bundle_off + 32].try_into().unwrap())
                as usize;
        let kernel_len =
            u64::from_le_bytes(image[bundle_off + 32..bundle_off + 40].try_into().unwrap())
                as usize;
        let initramfs_len =
            u64::from_le_bytes(image[bundle_off + 40..bundle_off + 48].try_into().unwrap())
                as usize;

        assert_eq!(toml_len, fake_toml.len());
        assert_eq!(cwasm_len, fake_cwasm.len());
        assert_eq!(kernel_len, fake_kernel.len());
        assert_eq!(initramfs_len, 0);

        let p0 = bundle_off + INITRD_BUNDLE_HEADER_SIZE;
        assert_eq!(&image[p0..p0 + toml_len], fake_toml);
        let p1 = p0 + toml_len;
        assert_eq!(&image[p1..p1 + cwasm_len], fake_cwasm);
        let p2 = p1 + cwasm_len;
        assert_eq!(&image[p2..p2 + kernel_len], fake_kernel);
    }

    #[test]
    fn test_pack_newc_cpio_alignment_and_headers() {
        let archive = pack_newc_cpio(&[
            CpioEntry::Dir {
                path: "/lib/modules",
                mode: 0o755,
            },
            CpioEntry::File {
                path: "/init",
                mode: 0o755,
                data: b"#!/bin/sh\necho hi\n",
            },
        ]);
        assert_eq!(archive.len() % 4, 0);
        assert_eq!(&archive[0..6], b"070701");
        assert!(
            archive
                .windows(b"TRAILER!!!\0".len())
                .any(|w| w == b"TRAILER!!!\0")
        );
    }

    mod ring0_verify_no_fp {
        extern crate alloc;
        include!("../../vmm-core-kmod/rust/src/verify_no_fp.rs");
    }

    #[test]
    fn test_ring0_verify_no_fp_malformed_elf_no_panic() {
        // Reproducer found by `fuzz_verify_no_fp` (formerly panicked with `shstr_hdr + 24` overflow).
        let fuzz_repro: &[u8] = &[
            0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x29,
            0x00, 0xff, 0xff, 0xff, 0x28, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0x72, 0x6e,
            0x67, 0x63, 0x09, 0x6f, 0x27, 0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61,
            0x70, 0x69, 0x6b, 0xad, 0x6c,
        ];
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(fuzz_repro).is_err());

        // Minimal ELF64 with `.text`, `.symtab`, `.strtab`, `.shstrtab` containing truncated
        // `0xf6` / `0xf7` functions (formerly panicked indexing `fn_bytes[pos]`) and overflow
        // `st_value + st_size`.
        for opcode in [0xf6u8, 0xf7u8] {
            let shstr = b"\0.shstrtab\0.text\0.symtab\0.strtab\0";
            let strtab = b"\0badfn\0";
            let text = [opcode];
            let mut symtab = Vec::new();
            symtab.extend_from_slice(&1u32.to_le_bytes()); // st_name = "badfn"
            symtab.push(0x02); // STT_FUNC
            symtab.push(0x00);
            symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = 1 (.text)
            symtab.extend_from_slice(&0u64.to_le_bytes()); // st_value = 0
            symtab.extend_from_slice(&(text.len() as u64).to_le_bytes());

            let mut elf = vec![0u8; 64];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2;
            elf[5] = 1;
            let shstr_off = elf.len() as u64;
            elf.extend_from_slice(shstr);
            let text_off = elf.len() as u64;
            elf.extend_from_slice(&text);
            let symtab_off = elf.len() as u64;
            elf.extend_from_slice(&symtab);
            let strtab_off = elf.len() as u64;
            elf.extend_from_slice(strtab);

            let e_shoff = elf.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>, sh_name: u32, sh_offset: u64, sh_size: u64| {
                let start = buf.len();
                buf.resize(start + 64, 0);
                buf[start..start + 4].copy_from_slice(&sh_name.to_le_bytes());
                buf[start + 24..start + 32].copy_from_slice(&sh_offset.to_le_bytes());
                buf[start + 32..start + 40].copy_from_slice(&sh_size.to_le_bytes());
            };
            push_shdr(&mut elf, 0, 0, 0); // 0: NULL
            push_shdr(&mut elf, 11, text_off, text.len() as u64); // 1: .text
            push_shdr(&mut elf, 17, symtab_off, symtab.len() as u64); // 2: .symtab
            push_shdr(&mut elf, 25, strtab_off, strtab.len() as u64); // 3: .strtab
            push_shdr(&mut elf, 1, shstr_off, shstr.len() as u64); // 4: .shstrtab

            elf[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            elf[58..60].copy_from_slice(&64u16.to_le_bytes());
            elf[60..62].copy_from_slice(&5u16.to_le_bytes());
            elf[62..64].copy_from_slice(&4u16.to_le_bytes());

            assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf).is_err());
        }
    }

    fn build_synthetic_cwasm_elf(
        text: &[u8],
        funcs: &[(&str, usize, usize)],
        extra_sections: &[(&str, u64, &[u8])],
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut symtab = Vec::new();
        for &(name, st_value, st_size) in funcs {
            let st_name = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            symtab.extend_from_slice(&st_name.to_le_bytes());
            symtab.push(0x02); // STT_FUNC
            symtab.push(0x00);
            symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = 1 (.text)
            symtab.extend_from_slice(&(st_value as u64).to_le_bytes());
            symtab.extend_from_slice(&(st_size as u64).to_le_bytes());
        }

        let mut shstr = vec![0u8];
        let mut add_shname = |name: &str| -> u32 {
            let off = shstr.len() as u32;
            shstr.extend_from_slice(name.as_bytes());
            shstr.push(0);
            off
        };
        let text_shname = add_shname(".text");
        let symtab_shname = add_shname(".symtab");
        let strtab_shname = add_shname(".strtab");
        let shstr_shname = add_shname(".shstrtab");
        let mut extra_shnames = Vec::with_capacity(extra_sections.len());
        for &(sec_name, _, _) in extra_sections {
            extra_shnames.push(add_shname(sec_name));
        }

        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB

        let text_off = elf.len() as u64;
        elf.extend_from_slice(text);
        let symtab_off = elf.len() as u64;
        elf.extend_from_slice(&symtab);
        let strtab_off = elf.len() as u64;
        elf.extend_from_slice(&strtab);
        let shstr_off = elf.len() as u64;
        elf.extend_from_slice(&shstr);

        let mut extra_offsets = Vec::with_capacity(extra_sections.len());
        for &(_, _, sec_data) in extra_sections {
            let off = elf.len() as u64;
            elf.extend_from_slice(sec_data);
            extra_offsets.push(off);
        }

        let e_shoff = elf.len() as u64;
        let push_shdr =
            |buf: &mut Vec<u8>, sh_name: u32, sh_flags: u64, sh_offset: u64, sh_size: u64| {
                let start = buf.len();
                buf.resize(start + 64, 0);
                buf[start..start + 4].copy_from_slice(&sh_name.to_le_bytes());
                buf[start + 8..start + 16].copy_from_slice(&sh_flags.to_le_bytes());
                buf[start + 24..start + 32].copy_from_slice(&sh_offset.to_le_bytes());
                buf[start + 32..start + 40].copy_from_slice(&sh_size.to_le_bytes());
            };
        push_shdr(&mut elf, 0, 0, 0, 0); // 0: NULL
        push_shdr(&mut elf, text_shname, 0x6, text_off, text.len() as u64); // 1: .text
        push_shdr(&mut elf, symtab_shname, 0, symtab_off, symtab.len() as u64); // 2: .symtab
        push_shdr(&mut elf, strtab_shname, 0, strtab_off, strtab.len() as u64); // 3: .strtab
        push_shdr(&mut elf, shstr_shname, 0, shstr_off, shstr.len() as u64); // 4: .shstrtab
        for ((&shname, &(_, sh_flags, sec_data)), &off) in extra_shnames
            .iter()
            .zip(extra_sections.iter())
            .zip(extra_offsets.iter())
        {
            push_shdr(&mut elf, shname, sh_flags, off, sec_data.len() as u64);
        }

        let e_shnum = (5 + extra_sections.len()) as u16;
        elf[40..48].copy_from_slice(&e_shoff.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&e_shnum.to_le_bytes());
        elf[62..64].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx
        elf
    }

    #[test]
    fn test_ring0_verify_no_fp_accepts_clean_elf_and_nops() {
        // fn1 [0..8], padding [8..20] (zeros, 0x90, 0xcc, multi-byte NOPs), fn2 [20..28], trailing padding [28..36]
        let mut text = Vec::new();
        text.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
        text.extend_from_slice(&[
            0x00, 0x90, 0xcc, 0x66, 0x90, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x00, 0x00,
        ]);
        text.extend_from_slice(&[0x53, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5b, 0xc3]);
        text.extend_from_slice(&[0x00, 0x00, 0x0f, 0x1f, 0x00, 0x90, 0xcc, 0x00]);

        let elf_sorted = build_synthetic_cwasm_elf(&text, &[("fn1", 0, 8), ("fn2", 20, 8)], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_sorted).is_ok());

        let elf_unsorted = build_synthetic_cwasm_elf(&text, &[("fn2", 20, 8), ("fn1", 0, 8)], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_unsorted).is_ok());
    }

    #[test]
    fn test_ring0_verify_no_fp_rejects_gaps_extra_exec_and_duplicates() {
        let valid_fn = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

        // 1. Hidden SSE / AVX / x87 opcodes smuggled inside an interior `.text` gap outside STT_FUNC
        for gadget in [
            [0xf2, 0x0f, 0x10, 0x06].as_slice(), // movsd (%rsi), %xmm0
            [0xc5, 0xf8, 0x57, 0xc0].as_slice(), // vxorps %xmm0, %xmm0, %xmm0
            [0xdd, 0x00].as_slice(),             // fldl (%rax)
        ] {
            let mut text = Vec::new();
            text.extend_from_slice(&valid_fn);
            text.extend_from_slice(gadget);
            let fn2_off = text.len();
            text.extend_from_slice(&valid_fn);
            let elf = build_synthetic_cwasm_elf(
                &text,
                &[("fn1", 0, valid_fn.len()), ("fn2", fn2_off, valid_fn.len())],
                &[],
            );
            assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf).is_err());
        }

        // 2. Hidden FP opcode in trailing `.text` bytes after the final STT_FUNC
        let mut trailing_text = valid_fn.to_vec();
        trailing_text.extend_from_slice(&[0x00, 0xf3, 0x0f, 0x6f, 0x1e]);
        let trailing_elf =
            build_synthetic_cwasm_elf(&trailing_text, &[("fn1", 0, valid_fn.len())], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&trailing_elf).is_err());

        // 3. Extra SHF_EXECINSTR section smuggling FP code
        let evil_sec_elf = build_synthetic_cwasm_elf(
            &valid_fn,
            &[("fn1", 0, valid_fn.len())],
            &[(".evil_exec", 0x6, &[0xf2, 0x0f, 0x10, 0x06, 0xc3])],
        );
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&evil_sec_elf).is_err());

        // 4. Duplicate `.text`, `.symtab`, and `.strtab` sections
        for (dup_name, dup_flags, dup_data) in [
            (".text", 0x6u64, [0xdd, 0x00, 0xc3].as_slice()),
            (".symtab", 0u64, [0u8; 24].as_slice()),
            (".strtab", 0u64, b"\0".as_slice()),
        ] {
            let dup_elf = build_synthetic_cwasm_elf(
                &valid_fn,
                &[("fn1", 0, valid_fn.len())],
                &[(dup_name, dup_flags, dup_data)],
            );
            assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&dup_elf).is_err());
        }
    }

    #[test]
    fn test_ring0_verify_no_fp_rejects_malformed_headers_overlaps_and_truncations() {
        let valid_fn = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

        // 1. e_shentsize < 64
        let mut small_shent =
            build_synthetic_cwasm_elf(&valid_fn, &[("fn1", 0, valid_fn.len())], &[]);
        small_shent[58..60].copy_from_slice(&32u16.to_le_bytes());
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&small_shent).is_err());

        // 2. e_shoff < 64 (overlapping ELF header)
        let mut bad_shoff =
            build_synthetic_cwasm_elf(&valid_fn, &[("fn1", 0, valid_fn.len())], &[]);
        bad_shoff[40..48].copy_from_slice(&16u64.to_le_bytes());
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&bad_shoff).is_err());

        // 3. Overlapping sections (`.symtab` sh_offset aliases `.text` sh_offset)
        let mut overlap =
            build_synthetic_cwasm_elf(&valid_fn, &[("fn1", 0, valid_fn.len())], &[]);
        let e_shoff = u64::from_le_bytes(overlap[40..48].try_into().unwrap()) as usize;
        let text_off_bytes = overlap[e_shoff + 64 + 24..e_shoff + 64 + 32].to_vec();
        overlap[e_shoff + 2 * 64 + 24..e_shoff + 2 * 64 + 32].copy_from_slice(&text_off_bytes);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&overlap).is_err());

        // 4. Truncated section header table (OOB)
        let mut oob_shtab =
            build_synthetic_cwasm_elf(&valid_fn, &[("fn1", 0, valid_fn.len())], &[]);
        oob_shtab.truncate(oob_shtab.len() - 8);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&oob_shtab).is_err());

        // 5. Truncated 0x0f, 0x0f 0xae, and disallowed fxsave (0x0f 0xae 0x00)
        for bad_insn in [
            [0x0f].as_slice(),
            [0x0f, 0xae].as_slice(),
            [0x0f, 0xae, 0x00, 0xc3].as_slice(),
        ] {
            let elf = build_synthetic_cwasm_elf(bad_insn, &[("badfn", 0, bad_insn.len())], &[]);
            assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf).is_err());
        }
    }

    #[test]
    fn test_ring0_verify_no_fp_endbr64_and_ibt_safe() {
        // 1. Valid function WITHOUT endbr64 -> no-FP passes, ibt_safe is false.
        let no_ibt_fn = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
        let elf_no_ibt =
            build_synthetic_cwasm_elf(&no_ibt_fn, &[("fn_no_ibt", 0, no_ibt_fn.len())], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_no_ibt).is_ok());
        assert_eq!(ring0_verify_no_fp::validate_cwasm_ibt(&elf_no_ibt), Ok(false));

        // 2. Valid function WITH endbr64 -> no-FP passes, ibt_safe is true.
        let ibt_fn = [
            0xf3, 0x0f, 0x1e, 0xfa, // endbr64
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3,
        ];
        let elf_ibt = build_synthetic_cwasm_elf(&ibt_fn, &[("fn_ibt", 0, ibt_fn.len())], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_ibt).is_ok());
        assert_eq!(ring0_verify_no_fp::validate_cwasm_ibt(&elf_ibt), Ok(true));

        // 3. Mixed ELF (one function with endbr64, one without) -> ibt_safe is false.
        let mut mixed_text = ibt_fn.to_vec();
        let fn2_off = mixed_text.len();
        mixed_text.extend_from_slice(&no_ibt_fn);
        let elf_mixed = build_synthetic_cwasm_elf(
            &mixed_text,
            &[("fn_ibt", 0, ibt_fn.len()), ("fn_no_ibt", fn2_off, no_ibt_fn.len())],
            &[],
        );
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_mixed).is_ok());
        assert_eq!(ring0_verify_no_fp::validate_cwasm_ibt(&elf_mixed), Ok(false));

        // 4. Malformed 0x0f 0x1e variants (non-endbr64, endbr32, extra prefix, truncated) rejected.
        for bad_endbr in [
            [0x0f, 0x1e, 0xfa, 0xc3].as_slice(),
            [0xf3, 0x0f, 0x1e, 0xfb, 0xc3].as_slice(),
            [0x66, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3].as_slice(),
            [0xf3, 0x48, 0x0f, 0x1e, 0xfa, 0xc3].as_slice(),
            [0xf3, 0x0f, 0x1e].as_slice(),
        ] {
            let elf = build_synthetic_cwasm_elf(bad_endbr, &[("bad_endbr", 0, bad_endbr.len())], &[]);
            assert!(
                ring0_verify_no_fp::validate_cwasm_no_fp(&elf).is_err(),
                "expected {bad_endbr:02x?} to be rejected"
            );
        }

        // 5. Jump-table IBT validation: all targets with endbr64 -> Ok(true);
        //    missing endbr64 on a jump-table target -> Ok(false).
        let build_jt_fn = |default_has_endbr64: bool| {
            let mut fn_bytes = vec![
                0xf3, 0x0f, 0x1e, 0xfa, // endbr64 (entry)
                0xb9, 0x01, 0x00, 0x00, 0x00, // mov $1, %ecx
                0x3b, 0xc8, // cmp %eax, %ecx
                0x0f, 0x42, 0xc8, // cmovb %eax, %ecx
                0x48, 0x8d, 0x15, 0x09, 0x00, 0x00, 0x00, // lea 9(%rip), %rdx
                0x48, 0x63, 0x04, 0x8a, // movslq (%rdx,%rcx,4), %rax
                0x48, 0x01, 0xc2, // addq %rax, %rdx
                0xff, 0xe2, // jmpq *%rdx
            ];
            let jt_start = fn_bytes.len();
            fn_bytes.extend_from_slice(&[0u8; 8]); // 2 rel32 entries (case0 + default)
            let case0_off = fn_bytes.len();
            fn_bytes.extend_from_slice(&[
                0xf3, 0x0f, 0x1e, 0xfa, // endbr64
                0xb8, 0x01, 0x00, 0x00, 0x00, // mov $1, %eax
                0xc3, // ret
            ]);
            let default_off = fn_bytes.len();
            if default_has_endbr64 {
                fn_bytes.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa]);
            }
            fn_bytes.extend_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);

            let rel0 = (case0_off as i32) - (jt_start as i32);
            let rel1 = (default_off as i32) - (jt_start as i32);
            fn_bytes[jt_start..jt_start + 4].copy_from_slice(&rel0.to_le_bytes());
            fn_bytes[jt_start + 4..jt_start + 8].copy_from_slice(&rel1.to_le_bytes());
            fn_bytes
        };

        let jt_good = build_jt_fn(true);
        let elf_jt_good = build_synthetic_cwasm_elf(&jt_good, &[("jt_good", 0, jt_good.len())], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_jt_good).is_ok());
        assert_eq!(ring0_verify_no_fp::validate_cwasm_ibt(&elf_jt_good), Ok(true));

        let jt_bad = build_jt_fn(false);
        let elf_jt_bad = build_synthetic_cwasm_elf(&jt_bad, &[("jt_bad", 0, jt_bad.len())], &[]);
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_jt_bad).is_ok());
        assert_eq!(ring0_verify_no_fp::validate_cwasm_ibt(&elf_jt_bad), Ok(false));

        // 6. Stray indirect jmp *%rax (ff e0) outside a jump table -> no-FP ok, ibt_safe false.
        let stray_ijmp_fn = [
            0xf3, 0x0f, 0x1e, 0xfa, // endbr64
            0xff, 0xe0, // jmpq *%rax
            0xc3, // ret
        ];
        let elf_stray_ijmp = build_synthetic_cwasm_elf(
            &stray_ijmp_fn,
            &[("stray_ijmp", 0, stray_ijmp_fn.len())],
            &[],
        );
        assert!(ring0_verify_no_fp::validate_cwasm_no_fp(&elf_stray_ijmp).is_ok());
        assert_eq!(
            ring0_verify_no_fp::validate_cwasm_ibt(&elf_stray_ijmp),
            Ok(false)
        );
    }

    #[test]
    fn test_airlock_uapi_and_syzkaller_layout_lockstep() {
        fn extract_braced_body<'a>(src: &'a str, marker: &str) -> &'a str {
            let pos = src
                .find(marker)
                .unwrap_or_else(|| panic!("missing marker {marker:?}"));
            let open = src[pos..]
                .find('{')
                .map(|off| pos + off + 1)
                .expect("missing opening '{'");
            let close = src[open..]
                .find('}')
                .map(|off| open + off)
                .expect("missing closing '}'");
            &src[open..close]
        }

        fn parse_rust_struct_fields(src: &str, marker: &str) -> Vec<(String, usize)> {
            let mut fields = Vec::new();
            for line in extract_braced_body(src, marker).lines() {
                let code = line.split("//").next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                let stmt = code.trim_end_matches(',').trim();
                let Some(rest) = stmt.strip_prefix("pub ") else {
                    continue;
                };
                let (name, r_ty) = rest.split_once(':').expect("Rust field ':'");
                let sz = match r_ty.trim() {
                    "u64" => 8usize,
                    "i32" | "u32" => 4usize,
                    other => panic!("unexpected Rust field type {other:?} in {marker}"),
                };
                fields.push((name.trim().to_string(), sz));
            }
            fields
        }

        let root = super::repo_root();
        let uapi_h = fs::read_to_string(root.join("vmm-core-kmod/c/airlock_uapi.h"))
            .expect("read airlock_uapi.h");
        let kapi_rs = fs::read_to_string(root.join("vmm-core-kmod/rust/src/kapi.rs"))
            .expect("read kapi.rs");
        let syz_txt = fs::read_to_string(root.join("vmm-core-kmod/syzkaller/dev_airlock.txt"))
            .expect("read dev_airlock.txt");
        let linux_host_rs = fs::read_to_string(root.join("vmm-io-host/src/linux_host.rs"))
            .expect("read linux_host.rs");

        let mut c_fields = Vec::new();
        for line in extract_braced_body(&uapi_h, "struct airlock_create_vm").lines() {
            let code = line.split("/*").next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            let stmt = code.trim_end_matches(';').trim();
            let mut parts = stmt.split_whitespace();
            let c_ty = parts.next().expect("C field type");
            let name = parts.next().expect("C field name").to_string();
            let sz = match c_ty {
                "__u64" => 8usize,
                "__s32" | "__u32" => 4usize,
                other => panic!("unexpected C field type {other:?} in airlock_uapi.h"),
            };
            c_fields.push((name, sz));
        }
        assert_eq!(c_fields.len(), 14);
        assert_eq!(c_fields.iter().map(|(_, s)| *s).sum::<usize>(), 88);

        assert_eq!(
            parse_rust_struct_fields(&kapi_rs, "pub struct AirlockCreateVmReq"),
            c_fields
        );
        assert_eq!(
            parse_rust_struct_fields(&linux_host_rs, "pub struct AirlockCreateVm"),
            c_fields
        );

        let mut syz_fields = Vec::new();
        for line in extract_braced_body(&syz_txt, "airlock_create_vm {").lines() {
            let code = line.split('#').next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            let mut parts = code.split_whitespace();
            let name = parts.next().expect("syzlang field name").to_string();
            let ty_spec = parts.collect::<Vec<_>>().join(" ");
            let sz = if ty_spec == "vma" || ty_spec.starts_with("ptr[") || ty_spec.contains("int64") {
                8usize
            } else if ty_spec.starts_with("fd") || ty_spec.contains("int32") {
                4usize
            } else {
                panic!("unexpected syzlang field type {ty_spec:?} for {name}");
            };
            syz_fields.push((name, sz));
        }
        assert_eq!(syz_fields, c_fields);

        assert!(uapi_h.contains("#define AIRLOCK_IOCTL_MAGIC 0xA4"));
        assert!(
            uapi_h.contains(
                "#define AIRLOCK_IOC_GET_API_VERSION _IOR(AIRLOCK_IOCTL_MAGIC, 0x00, __u32)"
            )
        );
        assert!(uapi_h.contains(
            "#define AIRLOCK_IOC_CREATE_VM       _IOW(AIRLOCK_IOCTL_MAGIC, 0x01, struct airlock_create_vm)"
        ));
        assert!(
            uapi_h.contains(
                "#define AIRLOCK_IOC_GET_CAPS        _IOR(AIRLOCK_IOCTL_MAGIC, 0x02, __u32)"
            )
        );
        assert!(linux_host_rs.contains(
            "crate::ioctl_write_ptr!(airlock_ioc_create_vm, 0xA4, 0x01, AirlockCreateVm);"
        ));
        for req_syz in [
            "ioctl$AIRLOCK_GET_API_VERSION(fd fd_airlock, cmd const[AIRLOCK_IOC_GET_API_VERSION]",
            "ioctl$AIRLOCK_GET_CAPS(fd fd_airlock, cmd const[AIRLOCK_IOC_GET_CAPS]",
            "ioctl$AIRLOCK_CREATE_VM(fd fd_airlock, cmd const[AIRLOCK_IOC_CREATE_VM]",
        ] {
            assert!(
                syz_txt.contains(req_syz),
                "missing syzlang ioctl declaration {req_syz:?}"
            );
        }
    }

    #[test]
    fn test_sanitizer_kconfig_profiles_and_stress_script_consistency() {
        let root = super::repo_root();
        let kmod_dir = root.join("vmm-core-kmod");
        let stress_sh = fs::read_to_string(root.join("vm_scripts/run-qemu-airlock-stress.sh"))
            .expect("read run-qemu-airlock-stress.sh");

        let profiles = [
            (
                "kasan",
                "l1-stress-debug.config",
                &["CONFIG_KASAN=y", "CONFIG_KASAN_VMALLOC=y", "CONFIG_DMA_API_DEBUG=y", "CONFIG_FAULT_INJECTION=y"][..],
                &["# CONFIG_DEBUG_KMEMLEAK is not set"][..],
            ),
            (
                "kcsan",
                "l1-stress-kcsan.config",
                &["CONFIG_KCSAN=y", "CONFIG_PROVE_LOCKING=y", "CONFIG_LOCKDEP=y"][..],
                &["# CONFIG_KASAN is not set", "# CONFIG_DEBUG_KMEMLEAK is not set"][..],
            ),
            (
                "kmemleak",
                "l1-stress-kmemleak.config",
                &["CONFIG_DEBUG_KMEMLEAK=y", "CONFIG_SLUB_DEBUG_ON=y", "CONFIG_PAGE_POISONING=y"][..],
                &["# CONFIG_KASAN is not set"][..],
            ),
            (
                "syzkaller",
                "l1-syzkaller.config",
                &["CONFIG_KCOV=y", "CONFIG_KCOV_INSTRUMENT_ALL=y", "CONFIG_KCOV_ENABLE_COMPARISONS=y"][..],
                &[][..],
            ),
            (
                "kmsan",
                "l1-stress-kmsan.config",
                &["CONFIG_KMSAN=y", "CONFIG_UBSAN=y", "CONFIG_UBSAN_BOUNDS=y", "CONFIG_UBSAN_SHIFT=y"][..],
                &["# CONFIG_KASAN is not set", "# CONFIG_KCSAN is not set", "# CONFIG_DEBUG_KMEMLEAK is not set"][..],
            ),
            (
                "kcfi",
                "l1-stress-kcfi.config",
                &[
                    "CONFIG_CFI=y",
                    "CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y",
                    "CONFIG_KFENCE=y",
                    "CONFIG_HARDENED_USERCOPY=y",
                    "CONFIG_FORTIFY_SOURCE=y",
                    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y",
                ][..],
                &[
                    "# CONFIG_CFI_PERMISSIVE is not set",
                    "# CONFIG_KASAN is not set",
                    "# CONFIG_KCSAN is not set",
                    "# CONFIG_KMSAN is not set",
                ][..],
            ),
        ];

        for (profile, cfg_name, required_lines, disabled_lines) in profiles {
            let cfg_txt = fs::read_to_string(kmod_dir.join(cfg_name))
                .unwrap_or_else(|e| panic!("failed reading {cfg_name}: {e}"));
            for line in required_lines {
                assert!(
                    cfg_txt.lines().any(|l| l.trim() == *line),
                    "{cfg_name} missing required option {line:?}"
                );
            }
            for line in disabled_lines {
                assert!(
                    cfg_txt.lines().any(|l| l.trim() == *line),
                    "{cfg_name} missing mutually-exclusive guard {line:?}"
                );
            }
            assert!(
                stress_sh.contains(&format!("{profile})")) && stress_sh.contains(cfg_name),
                "run-qemu-airlock-stress.sh missing profile case {profile:?} -> {cfg_name:?}"
            );
        }

        for expected_pattern in [
            "BUG:\\s*KASAN:",
            "BUG:\\s*KCSAN:",
            "BUG:\\s*KMSAN:",
            "BUG:\\s*KFENCE:",
            "CFI failure",
        ] {
            assert!(
                stress_sh.contains(expected_pattern),
                "run-qemu-airlock-stress.sh CRASH_PATTERNS missing {expected_pattern:?}"
            );
        }
    }
}
