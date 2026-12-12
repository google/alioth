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

//! Shared L1 multi-VM benchmark driver compiled identically for:
//! - Linux L1 (Airlock Ring-0 `airlock.ko` + Ring-3 `vmm-io-host-cwasm`)
//! - Motor OS L1 (Motor OS Ring-0 VMM + Ring-3 `motor-io-host-cwasm`)
//!
//! Spawns `N` concurrent L2 Linux VMs, measures boot latency, CPU usage, and memory usage,
//! shuts them down cleanly, then repeats the exact same protocol for `N` concurrent L2
//! PVH unikernel VMs. Emits structured `BENCH_*` lines on stdout for the L0 `cargo test` harness.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const LINUX_READY_MARKER: &str = "BusyBox initramfs booted successfully in WASM VMM!";
const PVH_READY_MARKER: &str = "Ready to accept connections unix";
const PVH_CMDLINE: &str =
    "--port 0 --unixsocket /tmp/valkey.sock --dir /tmp --appendonly no --loglevel notice --save";
const ESCAPE_BYTE: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriverMode {
    Airlock,
    Motor,
}

impl DriverMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Airlock => "airlock",
            Self::Motor => "motor",
        }
    }
}

struct Args {
    mode: DriverMode,
    vmm_bin: PathBuf,
    io_wasm: PathBuf,
    core_wasm: PathBuf,
    work_dir: PathBuf,
    num_vms: usize,
    vcpus: u32,
    mem_mib: u32,
    sample_secs: u64,
    boot_timeout_secs: u64,
    linux_kernel: PathBuf,
    linux_initrd: PathBuf,
    pvh_image: Option<PathBuf>,
    #[allow(dead_code)]
    profile: bool,
}

fn parse_args() -> Result<Args, String> {
    let cli: Vec<String> = std::env::args().collect();
    let mut raw: Vec<String> = Vec::new();
    let mut j = 1;
    while j < cli.len() {
        if cli[j] == "--args-file" {
            j += 1;
            let path = cli
                .get(j)
                .ok_or_else(|| "missing value for --args-file".to_string())?;
            let contents = fs::read_to_string(path)
                .map_err(|e| format!("failed to read args file '{path}': {e}"))?;
            for line in contents.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    raw.push(t.to_string());
                }
            }
        } else {
            raw.push(cli[j].clone());
        }
        j += 1;
    }

    let mut mode: Option<DriverMode> = None;
    let mut vmm_bin: Option<PathBuf> = None;
    let mut io_wasm: Option<PathBuf> = None;
    let mut core_wasm: Option<PathBuf> = None;
    let mut work_dir: Option<PathBuf> = None;
    let mut num_vms: usize = 8;
    let mut vcpus: u32 = 2;
    let mut mem_mib: u32 = 256;
    let mut sample_secs: u64 = 5;
    let mut boot_timeout_secs: u64 = 60;
    let mut linux_kernel: Option<PathBuf> = None;
    let mut linux_initrd: Option<PathBuf> = None;
    let mut pvh_image: Option<PathBuf> = None;
    let mut profile = false;

    let mut i = 0;
    while i < raw.len() {
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match raw[i].as_str() {
            "--mode" => {
                let v = next(&mut i, "--mode")?;
                mode = Some(match v.as_str() {
                    "airlock" => DriverMode::Airlock,
                    "motor" => DriverMode::Motor,
                    _ => return Err(format!("invalid --mode '{v}' (expected airlock|motor)")),
                });
            }
            "--vmm-bin" => vmm_bin = Some(PathBuf::from(next(&mut i, "--vmm-bin")?)),
            "--io-wasm" => io_wasm = Some(PathBuf::from(next(&mut i, "--io-wasm")?)),
            "--core-wasm" => core_wasm = Some(PathBuf::from(next(&mut i, "--core-wasm")?)),
            "--work-dir" => work_dir = Some(PathBuf::from(next(&mut i, "--work-dir")?)),
            "--num-vms" => {
                let v = next(&mut i, "--num-vms")?;
                num_vms = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --num-vms '{v}'"))?;
            }
            "--vcpus" => {
                let v = next(&mut i, "--vcpus")?;
                vcpus = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --vcpus '{v}'"))?;
            }
            "--mem-mib" => {
                let v = next(&mut i, "--mem-mib")?;
                mem_mib = v
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --mem-mib '{v}'"))?;
            }
            "--sample-secs" => {
                let v = next(&mut i, "--sample-secs")?;
                sample_secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --sample-secs '{v}'"))?;
            }
            "--boot-timeout-secs" => {
                let v = next(&mut i, "--boot-timeout-secs")?;
                boot_timeout_secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --boot-timeout-secs '{v}'"))?;
            }
            "--linux-kernel" => {
                linux_kernel = Some(PathBuf::from(next(&mut i, "--linux-kernel")?))
            }
            "--linux-initrd" => {
                linux_initrd = Some(PathBuf::from(next(&mut i, "--linux-initrd")?))
            }
            "--pvh-image" => {
                let v = next(&mut i, "--pvh-image")?;
                if !v.is_empty() {
                    pvh_image = Some(PathBuf::from(v));
                }
            }
            "--profile" => profile = true,
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    Ok(Args {
        mode: mode.ok_or("missing --mode")?,
        vmm_bin: vmm_bin.ok_or("missing --vmm-bin")?,
        io_wasm: io_wasm.ok_or("missing --io-wasm")?,
        core_wasm: core_wasm.ok_or("missing --core-wasm")?,
        work_dir: work_dir.ok_or("missing --work-dir")?,
        num_vms: num_vms.max(1),
        vcpus: vcpus.max(1),
        mem_mib: mem_mib.max(16),
        sample_secs,
        boot_timeout_secs: boot_timeout_secs.max(5),
        linux_kernel: linux_kernel.ok_or("missing --linux-kernel")?,
        linux_initrd: linux_initrd.ok_or("missing --linux-initrd")?,
        pvh_image,
        profile,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct L1Stats {
    num_cpus: u32,
    cpu_total_ns: u64,
    cpu_user_ns: u64,
    mem_total_kib: u64,
    mem_used_kib: u64,
}

#[cfg(target_os = "linux")]
struct L1Sampler;

#[cfg(target_os = "linux")]
impl L1Sampler {
    fn new() -> Self {
        Self
    }

    fn sample(&mut self) -> L1Stats {
        let mut num_cpus = 0u32;
        let mut user_ticks = 0u64;
        let mut kern_ticks = 0u64;

        if let Ok(stat) = fs::read_to_string("/proc/stat") {
            for line in stat.lines() {
                if let Some(rest) = line.strip_prefix("cpu ") {
                    let nums: Vec<u64> = rest
                        .split_whitespace()
                        .filter_map(|t| t.parse::<u64>().ok())
                        .collect();
                    let user = nums.first().copied().unwrap_or(0);
                    let nice = nums.get(1).copied().unwrap_or(0);
                    let sys = nums.get(2).copied().unwrap_or(0);
                    let irq = nums.get(5).copied().unwrap_or(0);
                    let softirq = nums.get(6).copied().unwrap_or(0);
                    let steal = nums.get(7).copied().unwrap_or(0);
                    user_ticks = user.saturating_add(nice);
                    kern_ticks = sys
                        .saturating_add(irq)
                        .saturating_add(softirq)
                        .saturating_add(steal);
                } else if line.starts_with("cpu")
                    && line
                        .as_bytes()
                        .get(3)
                        .is_some_and(|b| b.is_ascii_digit())
                {
                    num_cpus += 1;
                }
            }
        }

        let mut mem_total_kib = 0u64;
        let mut mem_avail_kib = 0u64;
        if let Ok(mi) = fs::read_to_string("/proc/meminfo") {
            for line in mi.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let val = v
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    match k {
                        "MemTotal" => mem_total_kib = val,
                        "MemAvailable" => mem_avail_kib = val,
                        _ => {}
                    }
                }
            }
        }

        // Linux `/proc/stat` always uses `USER_HZ = 100` (10 ms per tick).
        let cpu_user_ns = user_ticks.saturating_mul(10_000_000);
        let cpu_kern_ns = kern_ticks.saturating_mul(10_000_000);
        L1Stats {
            num_cpus: num_cpus.max(1),
            cpu_total_ns: cpu_user_ns.saturating_add(cpu_kern_ns),
            cpu_user_ns,
            mem_total_kib,
            mem_used_kib: mem_total_kib.saturating_sub(mem_avail_kib),
        }
    }
}

#[cfg(target_os = "motor")]
#[inline]
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            lateout("eax") lo,
            lateout("edx") hi,
            options(nostack)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(target_os = "motor")]
fn motor_idle_and_user_tsc(cpu: &moto_sys::stats::CpuStatsV1) -> (u64, u64) {
    let mut idle_tsc = 0u64;
    let mut user_tsc = 0u64;
    for idx in 0..(cpu.num_entries() as usize) {
        let entry = cpu.entry(idx);
        if entry.pid == moto_sys::stats::PID_SYSTEM {
            // In Motor OS, `PID_SYSTEM` (entry 0) records per-CPU `HLT` idle cycles.
            for per_cpu in entry.percpu_entries {
                idle_tsc = idle_tsc
                    .saturating_add(per_cpu.kernel)
                    .saturating_add(per_cpu.uspace);
            }
        } else if entry.pid > moto_sys::stats::PID_KERNEL {
            for per_cpu in entry.percpu_entries {
                user_tsc = user_tsc.saturating_add(per_cpu.uspace);
            }
        }
    }
    (idle_tsc, user_tsc)
}

#[cfg(target_os = "motor")]
struct L1Sampler {
    cpu: moto_sys::stats::CpuStatsV1,
    base_wall_tsc: u64,
    base_idle_tsc: u64,
}

#[cfg(target_os = "motor")]
struct MotorProfileSnap {
    per_pid: Vec<(u64, String, u64, u64, u64, u64)>, // (pid, name, kern_tsc, user_tsc, waits, wakes)
    metrics: Vec<(String, u64)>,
}

#[cfg(target_os = "motor")]
fn capture_motor_profile(cpu: &mut moto_sys::stats::CpuStatsV1) -> MotorProfileSnap {
    cpu.tick();
    let mut infos = vec![moto_sys::stats::ProcessInfoV1::default(); 64];
    let ninfo = moto_sys::stats::ProcessInfoV1::list(0, &mut infos).unwrap_or(0);
    let name_of = |pid: u64| -> String {
        if pid == 0 {
            return "idle".to_string();
        }
        if pid == 1 {
            return "kernel".to_string();
        }
        for info in &infos[..ninfo] {
            if info.pid == pid {
                return info.debug_name().to_string();
            }
        }
        "?".to_string()
    };

    let mut descs = vec![moto_sys::stats::MetricDescWire::new(0, ""); 128];
    let mut vals = vec![moto_sys::stats::MetricEntry::default(); 128];
    let nd = moto_sys::SysRay::query_stats_describe(&mut descs)
        .map(|(n, _)| n)
        .unwrap_or(0);
    let id_of = |target: &str| -> Option<u32> {
        descs[..nd]
            .iter()
            .find(|d| d.name_str() == target)
            .map(|d| d.metric)
    };
    let wait_id = id_of("sys_cpu_waits");
    let wake_id = id_of("sys_cpu_wakes");

    let mut per_pid = Vec::new();
    for info in &infos[..ninfo] {
        let pid = info.pid;
        let mut k = 0u64;
        let mut u = 0u64;
        for idx in 0..(cpu.num_entries() as usize) {
            let entry = cpu.entry(idx);
            if entry.pid == pid {
                for pc in entry.percpu_entries {
                    k = k.saturating_add(pc.kernel);
                    u = u.saturating_add(pc.uspace);
                }
                break;
            }
        }
        let mut waits = 0u64;
        let mut wakes = 0u64;
        if let Ok((nv, _)) = moto_sys::SysRay::query_stats(pid, &mut vals) {
            for v in &vals[..nv] {
                if Some(v.metric) == wait_id {
                    waits = v.value;
                } else if Some(v.metric) == wake_id {
                    wakes = v.value;
                }
            }
        }
        per_pid.push((pid, name_of(pid), k, u, waits, wakes));
    }

    let mut metrics = Vec::new();
    if let Ok((nv, _)) = moto_sys::SysRay::query_stats(moto_sys::stats::PID_KERNEL, &mut vals) {
        for v in &vals[..nv] {
            if let Some(d) = descs[..nd].iter().find(|d| d.metric == v.metric) {
                metrics.push((d.name_str().to_string(), v.value));
            }
        }
    }
    MotorProfileSnap { per_pid, metrics }
}

#[cfg(target_os = "motor")]
fn print_motor_profile_delta(label: &str, a: &MotorProfileSnap, b: &MotorProfileSnap) {
    let tsc_in_sec = moto_sys::KernelStaticPage::get().tsc_in_sec.max(1) as f64;
    for (pid, name, bk, bu, bwa, bwk) in &b.per_pid {
        let (ak, au, awa, awk) = a
            .per_pid
            .iter()
            .find(|(p, ..)| p == pid)
            .map(|&(_, _, k, u, wa, wk)| (k, u, wa, wk))
            .unwrap_or((0, 0, 0, 0));
        let dk_ms = (bk.saturating_sub(ak) as f64) * 1000.0 / tsc_in_sec;
        let du_ms = (bu.saturating_sub(au) as f64) * 1000.0 / tsc_in_sec;
        let dwa = bwa.saturating_sub(awa);
        let dwk = bwk.saturating_sub(awk);
        if dk_ms >= 0.5 || du_ms >= 0.5 || dwa > 0 || dwk > 0 {
            println!(
                "BENCH_PROFILE_{label}_PID pid={pid} name={name:?} kern_ms={dk_ms:.1} user_ms={du_ms:.1} waits={dwa} wakes={dwk}"
            );
        }
    }
    let mut mline = String::new();
    for (name, bv) in &b.metrics {
        let av = a
            .metrics
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
            .unwrap_or(0);
        let d = bv.saturating_sub(av);
        if d > 0
            && (name.contains("poll")
                || name.contains("irq")
                || name.contains("wait")
                || name.contains("wake")
                || name.contains("ipi")
                || name.contains("placement")
                || name.contains("yield")
                || name.contains("switch")
                || name.contains("tlb")
                || name.contains("sys_"))
        {
            mline.push_str(&format!(" {name}={d}"));
        }
    }
    println!("BENCH_PROFILE_{label}_METRICS{mline}");
    let _ = io::stdout().flush();
}

#[cfg(target_os = "motor")]
impl L1Sampler {
    fn new() -> Self {
        let mut cpu = moto_sys::stats::CpuStatsV1::new();
        let t0 = read_tsc();
        cpu.tick();
        let t1 = read_tsc();
        let base_wall_tsc = t0.saturating_add(t1.saturating_sub(t0) / 2);
        let (base_idle_tsc, _) = motor_idle_and_user_tsc(&cpu);
        Self {
            cpu,
            base_wall_tsc,
            base_idle_tsc,
        }
    }

    fn sample(&mut self) -> L1Stats {
        let t0 = read_tsc();
        self.cpu.tick();
        let t1 = read_tsc();
        let now_tsc = t0.saturating_add(t1.saturating_sub(t0) / 2);

        let page = moto_sys::KernelStaticPage::get();
        let tsc_in_sec = page.tsc_in_sec.max(1);
        let num_cpus = page.num_cpus.max(1);

        let (idle_tsc, user_tsc) = motor_idle_and_user_tsc(&self.cpu);
        let wall_delta_tsc = now_tsc.saturating_sub(self.base_wall_tsc) as u128;
        let capacity_tsc = wall_delta_tsc.saturating_mul(num_cpus as u128);
        let idle_delta_tsc = idle_tsc.saturating_sub(self.base_idle_tsc) as u128;
        let active_tsc = capacity_tsc.saturating_sub(idle_delta_tsc);

        let cpu_total_ns = (active_tsc.saturating_mul(1_000_000_000) / (tsc_in_sec as u128)) as u64;
        let cpu_user_ns = ((user_tsc as u128).saturating_mul(1_000_000_000) / (tsc_in_sec as u128))
            as u64;

        let (mem_total_kib, mem_used_kib) = match moto_sys::stats::MemoryStats::get() {
            Ok(ms) => (ms.available / 1024, ms.used() / 1024),
            Err(_) => (0, 0),
        };

        L1Stats {
            num_cpus,
            cpu_total_ns,
            cpu_user_ns,
            mem_total_kib,
            mem_used_kib,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "motor")))]
struct L1Sampler;

#[cfg(not(any(target_os = "linux", target_os = "motor")))]
impl L1Sampler {
    fn new() -> Self {
        Self
    }

    fn sample(&mut self) -> L1Stats {
        L1Stats::default()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn format_ms_from_us(us: u128) -> String {
    format!("{:.2}", (us as f64) / 1000.0)
}

fn format_ms_from_ns(ns: u64) -> String {
    format!("{:.2}", (ns as f64) / 1_000_000.0)
}

fn median_u128(vals: &[u128]) -> u128 {
    let mut s = vals.to_vec();
    s.sort_unstable();
    let n = s.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2
    }
}

fn median_u64(vals: &[u64]) -> u64 {
    let mut s = vals.to_vec();
    s.sort_unstable();
    let n = s.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2
    }
}

struct SharedPhaseState {
    ready_count: usize,
    boot_us: Vec<Option<u128>>,
    stdout_tails: Vec<Vec<u8>>,
    stderr_tails: Vec<Vec<u8>>,
}

struct ManagedVm {
    idx: usize,
    child: Child,
    stdin: Option<ChildStdin>,
    log_path: PathBuf,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl ManagedVm {
    fn kill_and_reap(&mut self) {
        self.stdin.take();
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(t) = self.stdout_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
    }
}

fn dump_vm_diag(vm: &ManagedVm, shared: &Mutex<SharedPhaseState>) {
    let (out, err) = {
        let g = shared.lock().unwrap();
        (
            String::from_utf8_lossy(&g.stdout_tails[vm.idx]).into_owned(),
            String::from_utf8_lossy(&g.stderr_tails[vm.idx]).into_owned(),
        )
    };
    let vmm_log = fs::read_to_string(&vm.log_path).unwrap_or_default();
    println!(
        "BENCH_DIAG vm={} stdout={:?} stderr={:?} log={:?}",
        vm.idx,
        out.trim(),
        err.trim(),
        vmm_log.trim()
    );
    let _ = io::stdout().flush();
}

fn build_linux_toml(args: &Args, log_path: &Path) -> String {
    format!(
        "log_file = \"{}\"\n\
         log_level = \"warn\"\n\
         kernel = \"{}\"\n\
         initramfs = \"{}\"\n\
         cmd_line = \"console=ttyS0 rdinit=/init quiet\"\n\
         num_cpus = {}\n\
         mem_size = \"{}M\"\n\
         blk = []\n",
        log_path.display(),
        args.linux_kernel.display(),
        args.linux_initrd.display(),
        args.vcpus,
        args.mem_mib,
    )
}

fn build_pvh_toml(args: &Args, pvh_image: &Path, log_path: &Path) -> String {
    format!(
        "log_file = \"{}\"\n\
         log_level = \"warn\"\n\
         pvh = \"{}\"\n\
         cmd_line = \"{}\"\n\
         num_cpus = {}\n\
         mem_size = \"{}M\"\n\
         serial = false\n\
         blk = []\n",
        log_path.display(),
        pvh_image.display(),
        PVH_CMDLINE,
        args.vcpus,
        args.mem_mib,
    )
}

fn run_phase(
    args: &Args,
    sampler: &mut L1Sampler,
    phase: &str,
    toml_contents: &[String],
    log_paths: &[PathBuf],
    ready_marker: &str,
    shutdown_bytes: &[u8],
) -> Result<(), String> {
    let n = args.num_vms;
    let mut toml_paths = Vec::with_capacity(n);
    for i in 0..n {
        let p = args.work_dir.join(format!("{phase}-{i}.toml"));
        fs::write(&p, &toml_contents[i])
            .map_err(|e| format!("failed to write '{}': {e}", p.display()))?;
        let _ = fs::remove_file(&log_paths[i]);
        toml_paths.push(p);
    }

    let pre = sampler.sample();
    println!(
        "BENCH_PHASE_START phase={phase} count={n} vcpus={} mem_mib={} l1_mem_before_kib={}",
        args.vcpus, args.mem_mib, pre.mem_used_kib
    );
    let _ = io::stdout().flush();

    let shared = Arc::new((
        Mutex::new(SharedPhaseState {
            ready_count: 0,
            boot_us: vec![None; n],
            stdout_tails: vec![Vec::new(); n],
            stderr_tails: vec![Vec::new(); n],
        }),
        Condvar::new(),
    ));

    let mut vms: Vec<ManagedVm> = Vec::with_capacity(n);
    let marker_bytes = ready_marker.as_bytes().to_vec();
    let t_phase_start = Instant::now();

    for i in 0..n {
        let mut cmd = Command::new(&args.vmm_bin);
        if args.mode == DriverMode::Airlock {
            cmd.arg("--airlock");
        } else {
            // CAP_VMM | CAP_FS_WRITE | CAP_NET | CAP_INTERACTIVE | CAP_SPAWN
            // Decline session terminal forwarding for piped background VM children so
            // Motor OS rt.vdso does not spawn competing 1 ms-polling terminal relays.
            cmd.env("MOTOR_OS_CAPS", "0x4344")
                .env("MOTURUS_STDIO_NO_TERMINAL", "true");
        }
        cmd.arg("-c")
            .arg(&toml_paths[i])
            .arg("-w")
            .arg(&args.io_wasm)
            .arg("--core-wasm")
            .arg(&args.core_wasm)
            .env("VMM_ESCAPE_BYTE", format!("0x{ESCAPE_BYTE:02x}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let t_spawn = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                for vm in &mut vms {
                    vm.kill_and_reap();
                }
                return Err(format!("phase={phase} vm={i} spawn failed: {e}"));
            }
        };

        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let shared_out = Arc::clone(&shared);
        let needle = marker_bytes.clone();
        let stdout_thread = thread::spawn(move || {
            let mut reader = stdout;
            let mut buf = [0u8; 4096];
            let mut rolling = Vec::with_capacity(8192);
            let mut found = false;
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        let chunk = &buf[..k];
                        if !found {
                            rolling.extend_from_slice(chunk);
                            if find_subslice(&rolling, &needle) {
                                found = true;
                                let elapsed_us = t_spawn.elapsed().as_micros();
                                let (lock, cvar) = &*shared_out;
                                let mut g = lock.lock().unwrap();
                                if g.boot_us[i].is_none() {
                                    g.boot_us[i] = Some(elapsed_us);
                                    g.ready_count += 1;
                                    cvar.notify_all();
                                }
                            } else if rolling.len() > 16384 {
                                let keep = rolling.len() - 4096;
                                rolling.drain(..keep);
                            }
                        }
                        let (lock, _) = &*shared_out;
                        let mut g = lock.lock().unwrap();
                        let tail = &mut g.stdout_tails[i];
                        tail.extend_from_slice(chunk);
                        if tail.len() > 4096 {
                            let drop_n = tail.len() - 4096;
                            tail.drain(..drop_n);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let shared_err = Arc::clone(&shared);
        let stderr_thread = thread::spawn(move || {
            let mut reader = stderr;
            let mut buf = [0u8; 2048];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        let (lock, _) = &*shared_err;
                        let mut g = lock.lock().unwrap();
                        let tail = &mut g.stderr_tails[i];
                        tail.extend_from_slice(&buf[..k]);
                        if tail.len() > 4096 {
                            let drop_n = tail.len() - 4096;
                            tail.drain(..drop_n);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        vms.push(ManagedVm {
            idx: i,
            child,
            stdin,
            log_path: log_paths[i].clone(),
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        });
    }

    // Wait for all N VMs to emit their readiness marker.
    let deadline = Instant::now() + Duration::from_secs(args.boot_timeout_secs);
    let mut boot_err: Option<String> = None;
    loop {
        let ready = {
            let (lock, cvar) = &*shared;
            let g = lock.lock().unwrap();
            if g.ready_count >= n {
                n
            } else {
                let now = Instant::now();
                if now >= deadline {
                    g.ready_count
                } else {
                    let wait = (deadline - now).min(Duration::from_millis(100));
                    let (g2, _) = cvar.wait_timeout(g, wait).unwrap();
                    g2.ready_count
                }
            }
        };
        if ready >= n {
            break;
        }
        for vm in &mut vms {
            if let Ok(Some(status)) = vm.child.try_wait() {
                let is_ready = shared.0.lock().unwrap().boot_us[vm.idx].is_some();
                if !is_ready {
                    dump_vm_diag(vm, &shared.0);
                    boot_err = Some(format!(
                        "phase={phase} vm={} exited early before ready (status={status})",
                        vm.idx
                    ));
                    break;
                }
            }
        }
        if boot_err.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            for vm in &vms {
                if shared.0.lock().unwrap().boot_us[vm.idx].is_none() {
                    dump_vm_diag(vm, &shared.0);
                }
            }
            boot_err = Some(format!(
                "phase={phase} timed out waiting for {n} VMs (ready={ready}/{n})"
            ));
            break;
        }
    }

    if let Some(err) = boot_err {
        for vm in &mut vms {
            vm.kill_and_reap();
        }
        return Err(err);
    }

    let boot_wall_us = t_phase_start.elapsed().as_micros();
    let post_boot = sampler.sample();
    let per_vm_us: Vec<u128> = {
        let g = shared.0.lock().unwrap();
        g.boot_us.iter().map(|v| v.unwrap_or(0)).collect()
    };
    let min_us = per_vm_us.iter().copied().min().unwrap_or(0);
    let max_us = per_vm_us.iter().copied().max().unwrap_or(0);
    let med_us = median_u128(&per_vm_us);
    let mean_us = per_vm_us.iter().sum::<u128>() / (n as u128);

    let boot_cpu_ns = post_boot.cpu_total_ns.saturating_sub(pre.cpu_total_ns);
    let boot_user_ns = post_boot
        .cpu_user_ns
        .saturating_sub(pre.cpu_user_ns)
        .min(boot_cpu_ns);
    let boot_kern_ns = boot_cpu_ns.saturating_sub(boot_user_ns);

    println!(
        "BENCH_PHASE_BOOTED phase={phase} count={n} ok={n} wall_ms={} min_ms={} med_ms={} mean_ms={} max_ms={} l1_cpu_ms={} l1_user_ms={} l1_kern_ms={} l1_mem_booted_kib={}",
        format_ms_from_us(boot_wall_us),
        format_ms_from_us(min_us),
        format_ms_from_us(med_us),
        format_ms_from_us(mean_us),
        format_ms_from_us(max_us),
        format_ms_from_ns(boot_cpu_ns),
        format_ms_from_ns(boot_user_ns),
        format_ms_from_ns(boot_kern_ns),
        post_boot.mem_used_kib,
    );
    let _ = io::stdout().flush();

    // Brief settle before steady-state sampling.
    thread::sleep(Duration::from_millis(500));

    let steady_start = sampler.sample();
    #[cfg(target_os = "motor")]
    let prof_steady_start = args
        .profile
        .then(|| capture_motor_profile(&mut sampler.cpu));
    let t_steady_start = Instant::now();
    println!(
        "BENCH_PHASE_SAMPLE_START phase={phase} sample_secs={}",
        args.sample_secs
    );
    let _ = io::stdout().flush();

    let mut mem_samples_kib = Vec::new();
    mem_samples_kib.push(steady_start.mem_used_kib);
    let sample_end_at = Instant::now() + Duration::from_secs(args.sample_secs);
    while Instant::now() < sample_end_at {
        let rem = sample_end_at.saturating_duration_since(Instant::now());
        thread::sleep(rem.min(Duration::from_millis(500)));
        mem_samples_kib.push(sampler.sample().mem_used_kib);
    }

    let steady_end = sampler.sample();
    #[cfg(target_os = "motor")]
    let prof_steady_end = prof_steady_start
        .as_ref()
        .map(|_| capture_motor_profile(&mut sampler.cpu));
    let steady_wall_us = t_steady_start.elapsed().as_micros();
    let mut alive = 0usize;
    for vm in &mut vms {
        if vm.child.try_wait().ok().flatten().is_none() {
            alive += 1;
        }
    }

    let steady_cpu_ns = steady_end
        .cpu_total_ns
        .saturating_sub(steady_start.cpu_total_ns);
    let steady_user_ns = steady_end
        .cpu_user_ns
        .saturating_sub(steady_start.cpu_user_ns)
        .min(steady_cpu_ns);
    let steady_kern_ns = steady_cpu_ns.saturating_sub(steady_user_ns);
    let steady_mem_med_kib = median_u64(&mem_samples_kib);
    let steady_mem_max_kib = mem_samples_kib.iter().copied().max().unwrap_or(0);
    let steady_mem_delta_kib = steady_mem_med_kib.saturating_sub(pre.mem_used_kib);

    println!(
        "BENCH_PHASE_STEADY phase={phase} alive={alive} count={n} wall_ms={} l1_cpu_ms={} l1_user_ms={} l1_kern_ms={} l1_mem_used_kib={} l1_mem_max_kib={} l1_mem_delta_kib={}",
        format_ms_from_us(steady_wall_us),
        format_ms_from_ns(steady_cpu_ns),
        format_ms_from_ns(steady_user_ns),
        format_ms_from_ns(steady_kern_ns),
        steady_mem_med_kib,
        steady_mem_max_kib,
        steady_mem_delta_kib,
    );
    let _ = io::stdout().flush();

    #[cfg(target_os = "motor")]
    if let (Some(ps), Some(pe)) = (prof_steady_start.as_ref(), prof_steady_end.as_ref()) {
        print_motor_profile_delta(&format!("{phase}_STEADY"), ps, pe);
    }

    if alive != n {
        for vm in &mut vms {
            dump_vm_diag(vm, &shared.0);
            vm.kill_and_reap();
        }
        return Err(format!(
            "phase={phase} only {alive}/{n} VMs survived steady-state window"
        ));
    }

    // Concurrent clean shutdown of all N VMs.
    let t_shut_start = Instant::now();
    for vm in &mut vms {
        if let Some(stdin) = vm.stdin.as_mut() {
            let _ = stdin.write_all(shutdown_bytes);
            let _ = stdin.flush();
        }
    }

    let shut_deadline = Instant::now() + Duration::from_secs(30);
    let mut exit_codes: Vec<Option<i32>> = vec![None; n];
    loop {
        let mut remaining = 0usize;
        for vm in &mut vms {
            if exit_codes[vm.idx].is_none() {
                match vm.child.try_wait() {
                    Ok(Some(st)) => {
                        exit_codes[vm.idx] = Some(st.code().unwrap_or(-1));
                    }
                    Ok(None) => remaining += 1,
                    Err(_) => {
                        exit_codes[vm.idx] = Some(-2);
                    }
                }
            }
        }
        if remaining == 0 || Instant::now() >= shut_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let shut_wall_us = t_shut_start.elapsed().as_micros();
    let mut ok_shut = 0usize;
    for vm in &mut vms {
        if exit_codes[vm.idx] == Some(0) {
            ok_shut += 1;
        } else {
            dump_vm_diag(vm, &shared.0);
            vm.kill_and_reap();
            continue;
        }
        vm.stdin.take();
        if let Some(t) = vm.stdout_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = vm.stderr_thread.take() {
            let _ = t.join();
        }
    }

    // Release all `Child` process handles before sampling post-shutdown memory.
    vms.clear();
    thread::sleep(Duration::from_millis(300));
    let post_shut = sampler.sample();
    println!(
        "BENCH_PHASE_SHUTDOWN phase={phase} ok={ok_shut} total={n} wall_ms={} l1_mem_after_kib={}",
        format_ms_from_us(shut_wall_us),
        post_shut.mem_used_kib,
    );
    let _ = io::stdout().flush();

    if ok_shut != n {
        return Err(format!(
            "phase={phase} clean shutdown failed: ok={ok_shut}/{n} codes={exit_codes:?}"
        ));
    }
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            println!("BENCH_ERROR msg={e:?}");
            let _ = io::stdout().flush();
            std::process::exit(2);
        }
    };

    if let Err(e) = fs::create_dir_all(&args.work_dir) {
        println!(
            "BENCH_ERROR msg=\"failed to create work_dir '{}': {e}\"",
            args.work_dir.display()
        );
        let _ = io::stdout().flush();
        std::process::exit(1);
    }

    let mut sampler = L1Sampler::new();
    let base = sampler.sample();
    println!(
        "BENCH_L1_READY mode={} cpus={} mem_total_kib={} mem_used_kib={}",
        args.mode.as_str(),
        base.num_cpus,
        base.mem_total_kib,
        base.mem_used_kib,
    );
    let _ = io::stdout().flush();

    // Phase 1: N concurrent Linux L2 VMs.
    let linux_logs: Vec<PathBuf> = (0..args.num_vms)
        .map(|i| args.work_dir.join(format!("linux-{i}.log")))
        .collect();
    let linux_tomls: Vec<String> = linux_logs
        .iter()
        .map(|lp| build_linux_toml(&args, lp))
        .collect();

    if let Err(e) = run_phase(
        &args,
        &mut sampler,
        "linux",
        &linux_tomls,
        &linux_logs,
        LINUX_READY_MARKER,
        b"poweroff -f\n",
    ) {
        println!("BENCH_ERROR msg={e:?}");
        let _ = io::stdout().flush();
        std::process::exit(1);
    }

    // Phase 2: N concurrent PVH L2 VMs (if image provided).
    if let Some(ref pvh_image) = args.pvh_image {
        let pvh_logs: Vec<PathBuf> = (0..args.num_vms)
            .map(|i| args.work_dir.join(format!("pvh-{i}.log")))
            .collect();
        let pvh_tomls: Vec<String> = pvh_logs
            .iter()
            .map(|lp| build_pvh_toml(&args, pvh_image, lp))
            .collect();

        if let Err(e) = run_phase(
            &args,
            &mut sampler,
            "pvh",
            &pvh_tomls,
            &pvh_logs,
            PVH_READY_MARKER,
            &[ESCAPE_BYTE, b'q'],
        ) {
            println!("BENCH_ERROR msg={e:?}");
            let _ = io::stdout().flush();
            std::process::exit(1);
        }
    } else {
        println!("BENCH_PHASE_SKIPPED phase=pvh reason=no_image");
        let _ = io::stdout().flush();
    }

    println!("BENCH_ALL_DONE mode={}", args.mode.as_str());
    let _ = io::stdout().flush();
}
