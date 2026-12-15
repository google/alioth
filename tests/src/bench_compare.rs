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

//! End-to-end L0 benchmark harness comparing:
//! - Airlock L1 (Linux Ring-0 `airlock.ko` + Linux Ring-3 `vmm-io-host-cwasm`)
//! - Motor OS VMM L1 (Motor OS Ring-0 `tests/kernel` + Motor OS Ring-3 `motor-io-host-cwasm`)
//!
//! Inside each L1 hypervisor, boots `N` (default 8) concurrent L2 Linux VMs, measures boot
//! latency, CPU usage, and memory usage (both L0 host `/proc` and L1 guest stats), shuts them
//! down cleanly, then repeats the exact same measurement for `N` concurrent L2 PVH unikernel VMs.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::many_nested::{
    count_online_cpus, median_u64, open_pty_with, parse_kb_fields, parse_kv, read_smaps_rollup_kb,
};
use crate::{
    CpioEntry, TempTestDir, append_cpio_overlay, ensure_airlock_base_artifacts,
    ensure_motor_io_host_artifacts, ensure_test_guest_artifacts, ensure_vmm_artifacts,
    find_chv_binary, linux_blobs_dir, motor_os_release_dir, repo_root, run_imager, vmm_prebuilt,
    vmm_profile,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L1Target {
    Airlock,
    Motor,
    Both,
}

#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub target: L1Target,
    pub num_vms: usize,
    pub l2_vcpus: u32,
    pub l2_mem_mib: u32,
    pub sample_secs: u64,
    pub boot_timeout_secs: u64,
    pub l1_vcpus: u32,
    pub l1_mem_mib: u32,
    pub pvh_image: Option<PathBuf>,
}

fn env_parse_u64(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("invalid {name}='{raw}'")),
        _ => default,
    }
}

impl BenchConfig {
    pub fn from_env() -> Self {
        let target = match std::env::var("BENCH_L1")
            .unwrap_or_else(|_| "both".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "airlock" | "linux" => L1Target::Airlock,
            "motor" | "motor-os" | "motor_os" => L1Target::Motor,
            "both" | "" => L1Target::Both,
            other => panic!("invalid BENCH_L1='{other}' (expected airlock|motor|both)"),
        };

        let num_vms = env_parse_u64("BENCH_NUM_VMS", 8).max(1) as usize;
        let l2_vcpus = env_parse_u64("BENCH_L2_CPUS", 2).max(1) as u32;
        let l2_mem_mib = env_parse_u64("BENCH_L2_MEM_MIB", 256).max(64) as u32;
        let sample_secs = env_parse_u64("BENCH_SAMPLE_SECS", 5).max(1);
        let boot_timeout_secs = env_parse_u64("BENCH_BOOT_TIMEOUT_SECS", 60).max(10);

        let host_cpus = count_online_cpus().max(1) as u32;
        let default_l1_vcpus = host_cpus.min(16);
        let mut l1_vcpus = env_parse_u64("BENCH_L1_CPUS", default_l1_vcpus as u64).max(2) as u32;
        if target != L1Target::Airlock && l1_vcpus > 16 {
            l1_vcpus = 16;
        }

        let min_ram = (num_vms as u32)
            .saturating_mul(l2_mem_mib)
            .saturating_add(1536)
            .max(4096);
        let l1_mem_mib = env_parse_u64("BENCH_L1_MEM_MIB", min_ram as u64) as u32;

        let pvh_image = if let Some(raw) = std::env::var_os("PVH_IMAGE") {
            let p = PathBuf::from(raw);
            if p.as_os_str().is_empty() {
                None
            } else {
                assert!(
                    p.is_file(),
                    "PVH_IMAGE='{}' does not point to an existing file",
                    p.display()
                );
                Some(p)
            }
        } else {
            None
        };

        Self {
            target,
            num_vms,
            l2_vcpus,
            l2_mem_mib,
            sample_secs,
            boot_timeout_secs,
            l1_vcpus,
            l1_mem_mib,
            pvh_image,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PhaseResult {
    pub count: usize,
    pub ok_boot: usize,
    pub alive: usize,
    pub ok_shutdown: usize,
    pub boot_wall_ms: f64,
    pub boot_min_ms: f64,
    pub boot_med_ms: f64,
    pub boot_max_ms: f64,
    pub l1_boot_cpu_ms: f64,
    pub l1_boot_user_ms: f64,
    pub l1_boot_kern_ms: f64,
    pub l0_boot_cpu_s: f64,
    pub steady_wall_ms: f64,
    pub l1_steady_cpu_ms: f64,
    pub l1_steady_user_ms: f64,
    pub l1_steady_kern_ms: f64,
    pub l0_steady_cpu_s: f64,
    pub l0_steady_wall_s: f64,
    pub l1_mem_before_kib: u64,
    pub l1_mem_used_kib: u64,
    pub l1_mem_delta_kib: u64,
    pub l1_mem_after_kib: u64,
    pub l0_rss_before_kib: u64,
    pub l0_pss_before_kib: u64,
    pub l0_rss_med_kib: u64,
    pub l0_pss_med_kib: u64,
    pub l0_rss_after_kib: u64,
    pub l0_pss_after_kib: u64,
    pub shutdown_wall_ms: f64,
}

impl PhaseResult {
    fn l0_steady_pct_1core(&self) -> f64 {
        if self.l0_steady_wall_s <= 0.0 {
            return 0.0;
        }
        (self.l0_steady_cpu_s / self.l0_steady_wall_s) * 100.0
    }

    fn l1_steady_pct_1core(&self) -> f64 {
        if self.steady_wall_ms <= 0.0 {
            return 0.0;
        }
        (self.l1_steady_cpu_ms / self.steady_wall_ms) * 100.0
    }

    fn l0_rss_delta_mib(&self) -> f64 {
        self.l0_rss_med_kib.saturating_sub(self.l0_rss_before_kib) as f64 / 1024.0
    }

    fn l0_pss_delta_mib(&self) -> f64 {
        self.l0_pss_med_kib.saturating_sub(self.l0_pss_before_kib) as f64 / 1024.0
    }

    fn l1_mem_delta_mib(&self) -> f64 {
        self.l1_mem_delta_kib as f64 / 1024.0
    }
}

#[derive(Clone, Debug, Default)]
pub struct L1RunResult {
    pub label: String,
    pub l1_boot_s: f64,
    pub l1_cpus: u32,
    pub l1_base_mem_used_kib: u64,
    pub l0_base_rss_kib: u64,
    pub l0_base_pss_kib: u64,
    pub phases: BTreeMap<String, PhaseResult>,
}

struct ChildKillGuard {
    child: Option<Child>,
}

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child already consumed")
    }

    fn wait_done(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("child already consumed");
        child.wait().expect("failed to wait on L0 CHV")
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn read_proc_cpu_seconds(pid: u32, clk_tck: f64) -> f64 {
    let path = format!("/proc/{pid}/stat");
    let Ok(data) = fs::read_to_string(&path) else {
        return 0.0;
    };
    let Some(rparen) = data.rfind(')') else {
        return 0.0;
    };
    let rest = data.get(rparen + 2..).unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
    (utime + stime) as f64 / clk_tck
}

fn read_proc_rss_pss_kib(pid: u32) -> (u64, u64) {
    let st_path = format!("/proc/{pid}/status");
    let rss = if Path::new(&st_path).exists() {
        parse_kb_fields(&st_path, &["VmRSS"])
            .get("VmRSS")
            .copied()
            .unwrap_or(0)
    } else {
        0
    };
    let (pss, sm_rss, _) = read_smaps_rollup_kb(pid);
    (rss.max(sm_rss), if pss > 0 { pss } else { rss })
}

fn write_master_all(master_fd: RawFd, bytes: &[u8]) {
    let mut off = 0;
    while off < bytes.len() {
        let n = unsafe {
            libc::write(
                master_fd,
                bytes[off..].as_ptr().cast(),
                bytes.len() - off,
            )
        };
        if n > 0 {
            off += n as usize;
        } else {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            panic!("failed writing to L0 PTY master: {err}");
        }
    }
}

fn ensure_linux_bench_driver() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = repo_root();
        let profile = vmm_profile();
        let out = root
            .join("target/x86_64-unknown-linux-musl")
            .join(profile)
            .join("vm_bench_driver");
        if !vmm_prebuilt() {
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let mut cmd = Command::new(&cargo);
            cmd.arg("build")
                .arg("--manifest-path")
                .arg(root.join("Cargo.toml"))
                .arg("-p")
                .arg("vmm-tests")
                .arg("--bin")
                .arg("vm_bench_driver")
                .arg("--target=x86_64-unknown-linux-musl");
            if profile == "release" {
                cmd.arg("--release");
            }
            let status = cmd
                .status()
                .expect("failed to invoke cargo build for vm_bench_driver");
            assert!(
                status.success(),
                "cargo build for x86_64-unknown-linux-musl vm_bench_driver failed"
            );
        }
        assert!(
            out.is_file(),
            "missing static Linux vm_bench_driver '{}'",
            out.display()
        );
        out
    })
}

fn kv_str<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn kv_u64(kv: &[(String, String)], key: &str) -> u64 {
    kv_str(kv, key)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn kv_f64(kv: &[(String, String)], key: &str) -> f64 {
    kv_str(kv, key)
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0)
}

struct LivePhaseSample {
    phase: String,
    l0_cpu_start: f64,
    l0_rss_before: u64,
    l0_pss_before: u64,
    in_steady: bool,
    l0_steady_cpu_start: f64,
    t_steady_start: Option<Instant>,
    l0_rss_samples: Vec<u64>,
    l0_pss_samples: Vec<u64>,
    last_poll: Instant,
}

struct SessionTracker {
    pid: u32,
    clk_tck: f64,
    t_launch: Instant,
    pty_eof: bool,
    line_buf: Vec<u8>,
    serial_tail: String,
    motor_rush_seen: bool,
    all_done: bool,
    error_msg: Option<String>,
    result: L1RunResult,
    active_phase: Option<LivePhaseSample>,
}

impl SessionTracker {
    fn new(label: &str, pid: u32, clk_tck: f64, t_launch: Instant) -> Self {
        Self {
            pid,
            clk_tck,
            t_launch,
            pty_eof: false,
            line_buf: Vec::new(),
            serial_tail: String::new(),
            motor_rush_seen: false,
            all_done: false,
            error_msg: None,
            result: L1RunResult {
                label: label.to_string(),
                ..Default::default()
            },
            active_phase: None,
        }
    }

    fn handle_line(&mut self, raw: &[u8]) {
        let lossy = String::from_utf8_lossy(raw);
        let text = lossy.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            return;
        }
        self.serial_tail.push_str(text);
        self.serial_tail.push('\n');
        if self.serial_tail.len() > 16384 {
            let cut = self.serial_tail.len() - 12000;
            let boundary = self
                .serial_tail
                .char_indices()
                .find(|(i, _)| *i >= cut)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.serial_tail.drain(..boundary);
        }

        if text.contains("motor-os:/user$")
            || text.contains("/user/bin/rush")
            || text.contains("/system/bin/rush")
        {
            self.motor_rush_seen = true;
        }

        if let Some(pos) = text.find("BENCH_") {
            let marker = &text[pos..];
            println!("[{}] {marker}", self.result.label);
            let _ = io::stdout().flush();
            self.handle_bench_marker(marker);
        } else if text.contains("Kernel panic") || text.contains("PANIC") {
            println!("[{}] {text}", self.result.label);
            let _ = io::stdout().flush();
        }
    }

    fn handle_bench_marker(&mut self, line: &str) {
        let kv = parse_kv(line);
        if line.starts_with("BENCH_L1_READY ") {
            self.result.l1_boot_s = self.t_launch.elapsed().as_secs_f64();
            self.result.l1_cpus = kv_u64(&kv, "cpus") as u32;
            self.result.l1_base_mem_used_kib = kv_u64(&kv, "mem_used_kib");
            let (rss, pss) = read_proc_rss_pss_kib(self.pid);
            self.result.l0_base_rss_kib = rss;
            self.result.l0_base_pss_kib = pss;
        } else if line.starts_with("BENCH_PHASE_START ") {
            let phase = kv_str(&kv, "phase").unwrap_or("unknown").to_string();
            let (rss, pss) = read_proc_rss_pss_kib(self.pid);
            let cpu = read_proc_cpu_seconds(self.pid, self.clk_tck);
            let entry = self.result.phases.entry(phase.clone()).or_default();
            entry.count = kv_u64(&kv, "count") as usize;
            entry.l1_mem_before_kib = kv_u64(&kv, "l1_mem_before_kib");
            entry.l0_rss_before_kib = rss;
            entry.l0_pss_before_kib = pss;
            self.active_phase = Some(LivePhaseSample {
                phase,
                l0_cpu_start: cpu,
                l0_rss_before: rss,
                l0_pss_before: pss,
                in_steady: false,
                l0_steady_cpu_start: 0.0,
                t_steady_start: None,
                l0_rss_samples: Vec::new(),
                l0_pss_samples: Vec::new(),
                last_poll: Instant::now(),
            });
        } else if line.starts_with("BENCH_PHASE_BOOTED ") {
            let phase = kv_str(&kv, "phase").unwrap_or("unknown").to_string();
            let cpu_now = read_proc_cpu_seconds(self.pid, self.clk_tck);
            let l0_boot_cpu_s = self
                .active_phase
                .as_ref()
                .filter(|ap| ap.phase == phase)
                .map(|ap| (cpu_now - ap.l0_cpu_start).max(0.0))
                .unwrap_or(0.0);
            let entry = self.result.phases.entry(phase).or_default();
            entry.ok_boot = kv_u64(&kv, "ok") as usize;
            entry.boot_wall_ms = kv_f64(&kv, "wall_ms");
            entry.boot_min_ms = kv_f64(&kv, "min_ms");
            entry.boot_med_ms = kv_f64(&kv, "med_ms");
            entry.boot_max_ms = kv_f64(&kv, "max_ms");
            entry.l1_boot_cpu_ms = kv_f64(&kv, "l1_cpu_ms");
            entry.l1_boot_user_ms = kv_f64(&kv, "l1_user_ms");
            entry.l1_boot_kern_ms = kv_f64(&kv, "l1_kern_ms");
            entry.l0_boot_cpu_s = l0_boot_cpu_s;
        } else if line.starts_with("BENCH_PHASE_SAMPLE_START ") {
            let phase = kv_str(&kv, "phase").unwrap_or("unknown");
            if let Some(ap) = self.active_phase.as_mut()
                && ap.phase == phase
            {
                let (rss, pss) = read_proc_rss_pss_kib(self.pid);
                ap.in_steady = true;
                ap.l0_steady_cpu_start = read_proc_cpu_seconds(self.pid, self.clk_tck);
                ap.t_steady_start = Some(Instant::now());
                ap.l0_rss_samples.push(rss);
                ap.l0_pss_samples.push(pss);
                ap.last_poll = Instant::now();
            }
        } else if line.starts_with("BENCH_PHASE_STEADY ") {
            let phase = kv_str(&kv, "phase").unwrap_or("unknown").to_string();
            let cpu_now = read_proc_cpu_seconds(self.pid, self.clk_tck);
            let (rss_now, pss_now) = read_proc_rss_pss_kib(self.pid);
            let (l0_cpu_s, l0_wall_s, rss_med, pss_med, rss_before, pss_before) =
                if let Some(ap) = self.active_phase.as_mut()
                    && ap.phase == phase
                {
                    ap.in_steady = false;
                    ap.l0_rss_samples.push(rss_now);
                    ap.l0_pss_samples.push(pss_now);
                    let wall = ap
                        .t_steady_start
                        .map(|t| t.elapsed().as_secs_f64())
                        .unwrap_or(0.0);
                    (
                        (cpu_now - ap.l0_steady_cpu_start).max(0.0),
                        wall,
                        median_u64(&ap.l0_rss_samples) as u64,
                        median_u64(&ap.l0_pss_samples) as u64,
                        ap.l0_rss_before,
                        ap.l0_pss_before,
                    )
                } else {
                    (0.0, 0.0, rss_now, pss_now, 0, 0)
                };
            let entry = self.result.phases.entry(phase).or_default();
            entry.alive = kv_u64(&kv, "alive") as usize;
            entry.steady_wall_ms = kv_f64(&kv, "wall_ms");
            entry.l1_steady_cpu_ms = kv_f64(&kv, "l1_cpu_ms");
            entry.l1_steady_user_ms = kv_f64(&kv, "l1_user_ms");
            entry.l1_steady_kern_ms = kv_f64(&kv, "l1_kern_ms");
            entry.l1_mem_used_kib = kv_u64(&kv, "l1_mem_used_kib");
            entry.l1_mem_delta_kib = kv_u64(&kv, "l1_mem_delta_kib");
            entry.l0_steady_cpu_s = l0_cpu_s;
            entry.l0_steady_wall_s = l0_wall_s;
            entry.l0_rss_med_kib = rss_med;
            entry.l0_pss_med_kib = pss_med;
            if entry.l0_rss_before_kib == 0 {
                entry.l0_rss_before_kib = rss_before;
                entry.l0_pss_before_kib = pss_before;
            }
        } else if line.starts_with("BENCH_PHASE_SHUTDOWN ") {
            let phase = kv_str(&kv, "phase").unwrap_or("unknown").to_string();
            let (rss, pss) = read_proc_rss_pss_kib(self.pid);
            let entry = self.result.phases.entry(phase).or_default();
            entry.ok_shutdown = kv_u64(&kv, "ok") as usize;
            entry.shutdown_wall_ms = kv_f64(&kv, "wall_ms");
            entry.l1_mem_after_kib = kv_u64(&kv, "l1_mem_after_kib");
            entry.l0_rss_after_kib = rss;
            entry.l0_pss_after_kib = pss;
            self.active_phase = None;
        } else if line.starts_with("BENCH_ALL_DONE") {
            self.all_done = true;
        } else if line.starts_with("BENCH_ERROR") {
            self.error_msg = Some(line.to_string());
        }
    }

    fn maybe_poll_steady(&mut self) {
        if let Some(ap) = self.active_phase.as_mut()
            && ap.in_steady
            && ap.last_poll.elapsed() >= Duration::from_millis(250)
        {
            let (rss, pss) = read_proc_rss_pss_kib(self.pid);
            ap.l0_rss_samples.push(rss);
            ap.l0_pss_samples.push(pss);
            ap.last_poll = Instant::now();
        }
    }

    fn pump_once(&mut self, master_fd: RawFd, timeout: Duration) {
        self.maybe_poll_steady();
        if self.pty_eof {
            std::thread::sleep(timeout.min(Duration::from_millis(50)));
            return;
        }
        let timeout_ms = (timeout.as_secs_f64() * 1000.0)
            .ceil()
            .clamp(0.0, i32::MAX as f64) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: master_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if prc <= 0 {
            return;
        }
        let mut buf = [0u8; 65536];
        let n = unsafe { libc::read(master_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                    return;
                }
            }
            self.pty_eof = true;
            return;
        }
        self.line_buf.extend_from_slice(&buf[..n as usize]);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.line_buf.drain(..=pos).collect();
            self.handle_line(&line[..line.len() - 1]);
        }
        // Check partial line for Motor OS rush prompt (which has no trailing newline).
        if !self.motor_rush_seen && !self.line_buf.is_empty() {
            let partial = String::from_utf8_lossy(&self.line_buf);
            if partial.contains("motor-os:/user$") {
                self.motor_rush_seen = true;
            }
        }
    }

    fn wait_until<F>(
        &mut self,
        child: &mut ChildKillGuard,
        master_fd: RawFd,
        pred: F,
        timeout: Duration,
        desc: &str,
    ) where
        F: Fn(&Self) -> bool,
    {
        let deadline = Instant::now() + timeout;
        while !pred(self) {
            if let Some(ref err) = self.error_msg {
                panic!(
                    "[{}] benchmark driver failed before {desc}: {err}\n--- serial tail ---\n{}",
                    self.result.label, self.serial_tail
                );
            }
            if let Ok(Some(st)) = child.as_mut().try_wait() {
                self.drain_brief(master_fd);
                if pred(self) {
                    return;
                }
                panic!(
                    "[{}] L0 CHV exited unexpectedly ({st}) before {desc}\n--- serial tail ---\n{}",
                    self.result.label, self.serial_tail
                );
            }
            if Instant::now() >= deadline {
                panic!(
                    "[{}] timed out waiting for {desc}\n--- serial tail ---\n{}",
                    self.result.label, self.serial_tail
                );
            }
            self.pump_once(master_fd, Duration::from_millis(100));
        }
    }

    fn drain_brief(&mut self, master_fd: RawFd) {
        let end = Instant::now() + Duration::from_millis(300);
        while Instant::now() < end && !self.pty_eof {
            self.pump_once(master_fd, Duration::from_millis(50));
        }
        if !self.line_buf.is_empty() {
            let rem = std::mem::take(&mut self.line_buf);
            self.handle_line(&rem);
        }
    }
}

fn spawn_l0_chv(
    tmp: &TempTestDir,
    l1_vcpus: u32,
    l1_mem_mib: u32,
    kernel: &Path,
    initramfs: &Path,
    cmdline: &str,
    disk_raw: Option<&Path>,
) -> (ChildKillGuard, File, Instant) {
    let chv_bin = find_chv_binary();
    let (master, slave_fd) = open_pty_with(true, true);
    let slave_dup = unsafe { libc::dup(slave_fd) };
    assert!(slave_dup >= 0, "dup(slave_fd) failed");
    let slave_in = unsafe { File::from_raw_fd(slave_fd) };
    let slave_out = unsafe { File::from_raw_fd(slave_dup) };
    let log_path = tmp.path().join("chv-l0.log");

    let mut cmd = Command::new(&chv_bin);
    cmd.current_dir(tmp.path())
        .arg("--cpus")
        .arg(format!("boot={l1_vcpus},nested=on"))
        .arg("--memory")
        .arg(format!("size={l1_mem_mib}M,thp=on"))
        .arg("--console")
        .arg("off")
        .arg("--serial")
        .arg("tty")
        .arg("--log-file")
        .arg(&log_path)
        .arg("--kernel")
        .arg(kernel)
        .arg("--initramfs")
        .arg(initramfs)
        .arg("--cmdline")
        .arg(cmdline);

    if let Some(disk) = disk_raw {
        cmd.arg("--disk")
            .arg(format!("path={},image_type=raw", disk.display()));
    }

    cmd.stdin(Stdio::from(slave_in))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::null());

    let t_launch = Instant::now();
    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", chv_bin.display()));
    (ChildKillGuard::new(child), master, t_launch)
}

pub fn run_airlock_l1(cfg: &BenchConfig) -> L1RunResult {
    let airlock = ensure_airlock_base_artifacts();
    let vmm_dir = ensure_vmm_artifacts();
    let driver_bin = ensure_linux_bench_driver();
    let blobs = linux_blobs_dir();
    let tmp = TempTestDir::new("bench-airlock-l1");

    let base_initramfs = fs::read(blobs.join("initramfs.cpio.gz"))
        .expect("failed to read .deps/guest-images/initramfs.cpio.gz");
    let l2_bzimage =
        fs::read(blobs.join("bzImage")).expect("failed to read .deps/guest-images/bzImage");
    let airlock_ko = fs::read(&airlock.airlock_ko).expect("failed to read airlock.ko");
    let io_host_bin =
        fs::read(vmm_dir.join("vmm-io-host-cwasm")).expect("failed to read vmm-io-host-cwasm");
    let io_mod = fs::read(vmm_dir.join("vmm-io.cwasm")).expect("failed to read vmm-io.cwasm");
    let core_mod = fs::read(vmm_dir.join("vmm-core-motor.cwasm"))
        .expect("failed to read vmm-core-motor.cwasm");
    let driver_bytes = fs::read(driver_bin).expect("failed to read vm_bench_driver");
    let pvh_bytes = cfg
        .pvh_image
        .as_ref()
        .map(|p| fs::read(p).unwrap_or_else(|e| panic!("failed to read '{}': {e}", p.display())));

    let pvh_arg = if pvh_bytes.is_some() {
        "--pvh-image /opt/airlock/pvh.img"
    } else {
        ""
    };

    let init_script = format!(
        "#!/bin/sh\n\
         mount -t proc proc /proc\n\
         mount -t sysfs sysfs /sys\n\
         mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n\
         mkdir -p /tmp /tmp/bench\n\
         mount -t tmpfs tmpfs /tmp\n\
         insmod /lib/modules/airlock.ko\n\
         dmesg -n 4 2>/dev/null || true\n\
         /opt/airlock/vm-bench-driver \\\n\
           --mode airlock \\\n\
           --vmm-bin /opt/airlock/vmm-io-host-cwasm \\\n\
           --io-wasm /opt/airlock/vmm-io.cwasm \\\n\
           --core-wasm /opt/airlock/vmm-core-motor.cwasm \\\n\
           --work-dir /tmp/bench \\\n\
           --num-vms {} \\\n\
           --vcpus {} \\\n\
           --mem-mib {} \\\n\
           --sample-secs {} \\\n\
           --boot-timeout-secs {} \\\n\
           --linux-kernel /opt/airlock/bzImage \\\n\
           --linux-initrd /opt/airlock/initramfs.cpio.gz \\\n\
           {pvh_arg}\n\
         rc=$?\n\
         rmmod airlock || true\n\
         echo \"BENCH_L1_EXIT rc=$rc\"\n\
         poweroff -f\n",
        cfg.num_vms, cfg.l2_vcpus, cfg.l2_mem_mib, cfg.sample_secs, cfg.boot_timeout_secs,
    );

    let mut entries = vec![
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
            path: "opt/airlock/vmm-io-host-cwasm",
            mode: 0o755,
            data: &io_host_bin,
        },
        CpioEntry::File {
            path: "opt/airlock/vmm-io.cwasm",
            mode: 0o644,
            data: &io_mod,
        },
        CpioEntry::File {
            path: "opt/airlock/vmm-core-motor.cwasm",
            mode: 0o644,
            data: &core_mod,
        },
        CpioEntry::File {
            path: "opt/airlock/vm-bench-driver",
            mode: 0o755,
            data: &driver_bytes,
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
            path: "init",
            mode: 0o755,
            data: init_script.as_bytes(),
        },
    ];
    if let Some(ref pvh) = pvh_bytes {
        entries.push(CpioEntry::File {
            path: "opt/airlock/pvh.img",
            mode: 0o644,
            data: pvh,
        });
    }

    let l1_initramfs = tmp.path().join("l1-airlock-bench.cpio");
    let combined = append_cpio_overlay(&base_initramfs, &entries);
    fs::write(&l1_initramfs, &combined).expect("failed to write L1 Airlock bench initramfs");

    let (mut child, master, t_launch) = spawn_l0_chv(
        &tmp,
        cfg.l1_vcpus,
        cfg.l1_mem_mib,
        &airlock.bzimage,
        &l1_initramfs,
        "console=ttyS0 rdinit=/init quiet",
        None,
    );
    let pid = child.as_mut().id();
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let master_fd = master.as_raw_fd();

    let mut tracker = SessionTracker::new("Airlock-L1", pid, clk_tck, t_launch);
    let total_timeout = Duration::from_secs(cfg.boot_timeout_secs * 2 + cfg.sample_secs * 2 + 60);
    tracker.wait_until(
        &mut child,
        master_fd,
        |s| s.all_done,
        total_timeout,
        "BENCH_ALL_DONE",
    );

    // Wait for L1 clean poweroff.
    let exit_dl = Instant::now() + Duration::from_secs(20);
    while child.as_mut().try_wait().ok().flatten().is_none() && Instant::now() < exit_dl {
        tracker.pump_once(master_fd, Duration::from_millis(50));
    }
    let status = child.wait_done();
    assert!(
        status.success(),
        "L1 Airlock CHV exited with non-zero status {status}\n--- serial tail ---\n{}",
        tracker.serial_tail
    );
    tracker.result
}

pub fn run_motor_os_l1(cfg: &BenchConfig) -> L1RunResult {
    let guest = ensure_test_guest_artifacts();
    let motor_out = ensure_motor_io_host_artifacts();
    let moto_dir = motor_os_release_dir();
    let blobs = linux_blobs_dir();
    let tmp = TempTestDir::new("bench-motor-l1");

    let imager = moto_dir.join("tools/imager");
    let qcow2 = moto_dir.join("motor-os.qcow2");
    let l1_initrd = moto_dir.join("initrd");
    let driver_bin = motor_out.join("vm-bench-driver");

    for required in [&imager, &qcow2, &l1_initrd, &driver_bin] {
        assert!(
            required.is_file(),
            "missing required Motor OS benchmark artifact '{}'",
            required.display()
        );
    }

    let l1_disk = tmp.path().join("l1-motor-bench.raw");
    run_imager(
        &imager,
        &[
            "resize",
            "-i",
            qcow2.to_str().unwrap(),
            "-o",
            l1_disk.to_str().unwrap(),
            "--size",
            "256M",
        ],
    );

    let init_cfg = tmp.path().join("sys-init.cfg");
    fs::write(
        &init_cfg,
        "tty:/system/services/sys-tty\nstrobe:/system/services/strobe\n",
    )
    .expect("failed to write Motor OS sys-init.cfg");
    let disk_s = l1_disk.to_str().unwrap();
    run_imager(
        &imager,
        &[
            "put",
            disk_s,
            init_cfg.to_str().unwrap(),
            "/system/cfg/sys-init.cfg",
        ],
    );
    run_imager(&imager, &["mkdir", "--mode", "rwxrwxr-x", disk_s, "/user/vm"]);

    let mut args_lines = vec![
        "--mode".to_string(),
        "motor".to_string(),
        "--vmm-bin".to_string(),
        "/user/vm/motor-io-host-cwasm".to_string(),
        "--io-wasm".to_string(),
        "/user/vm/vmm-io.cwasm".to_string(),
        "--core-wasm".to_string(),
        "/user/vm/vmm-core.cwasm".to_string(),
        "--work-dir".to_string(),
        "/user/tmp/bench".to_string(),
        "--num-vms".to_string(),
        cfg.num_vms.to_string(),
        "--vcpus".to_string(),
        cfg.l2_vcpus.to_string(),
        "--mem-mib".to_string(),
        cfg.l2_mem_mib.to_string(),
        "--sample-secs".to_string(),
        cfg.sample_secs.to_string(),
        "--boot-timeout-secs".to_string(),
        cfg.boot_timeout_secs.to_string(),
        "--linux-kernel".to_string(),
        "/user/vm/bzImage".to_string(),
        "--linux-initrd".to_string(),
        "/user/vm/initramfs.cpio.gz".to_string(),
    ];
    if cfg.pvh_image.is_some() {
        args_lines.push("--pvh-image".to_string());
        args_lines.push("/user/vm/pvh.img".to_string());
    }
    if std::env::var_os("BENCH_PROFILE").is_some_and(|v| v != "0" && !v.is_empty()) {
        args_lines.push("--profile".to_string());
    }
    let args_file = tmp.path().join("bench.args");
    fs::write(&args_file, format!("{}\n", args_lines.join("\n")))
        .expect("failed to write Motor OS bench.args");

    let mut uploads: Vec<(PathBuf, &str)> = vec![
        (motor_out.join("motor-io-host-cwasm"), "/user/vm/motor-io-host-cwasm"),
        (motor_out.join("vmm-io.cwasm"), "/user/vm/vmm-io.cwasm"),
        (motor_out.join("vmm-core.cwasm"), "/user/vm/vmm-core.cwasm"),
        (driver_bin, "/user/vm/vm-bench-driver"),
        (args_file, "/user/vm/bench.args"),
        (blobs.join("bzImage"), "/user/vm/bzImage"),
        (blobs.join("initramfs.cpio.gz"), "/user/vm/initramfs.cpio.gz"),
    ];
    if let Some(ref pvh) = cfg.pvh_image {
        uploads.push((pvh.clone(), "/user/vm/pvh.img"));
    }
    for (src, dst) in uploads {
        run_imager(&imager, &["put", disk_s, src.to_str().unwrap(), dst]);
    }

    let (mut child, master, t_launch) = spawn_l0_chv(
        &tmp,
        cfg.l1_vcpus,
        cfg.l1_mem_mib,
        &guest.kloader,
        &l1_initrd,
        "system-tty",
        Some(&l1_disk),
    );
    let pid = child.as_mut().id();
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let master_fd = master.as_raw_fd();

    let mut tracker = SessionTracker::new("MotorOS-L1", pid, clk_tck, t_launch);
    tracker.wait_until(
        &mut child,
        master_fd,
        |s| s.motor_rush_seen,
        Duration::from_secs(30),
        "Motor OS rush shell",
    );

    std::thread::sleep(Duration::from_millis(200));
    let launch_cmd = "MOTOR_OS_CAPS=0x434c /user/vm/vm-bench-driver --args-file /user/vm/bench.args\r";
    write_master_all(master_fd, launch_cmd.as_bytes());

    let total_timeout = Duration::from_secs(cfg.boot_timeout_secs * 2 + cfg.sample_secs * 2 + 60);
    tracker.wait_until(
        &mut child,
        master_fd,
        |s| s.all_done,
        total_timeout,
        "BENCH_ALL_DONE",
    );

    // Cleanly power off Motor OS L1 via rush `exit`.
    std::thread::sleep(Duration::from_millis(200));
    write_master_all(master_fd, b"exit\r");

    let exit_dl = Instant::now() + Duration::from_secs(15);
    while child.as_mut().try_wait().ok().flatten().is_none() && Instant::now() < exit_dl {
        tracker.pump_once(master_fd, Duration::from_millis(50));
    }
    let status = child.wait_done();
    assert!(
        status.success(),
        "L1 Motor OS CHV exited with non-zero status {status}\n--- serial tail ---\n{}",
        tracker.serial_tail
    );
    tracker.result
}

fn fmt_opt_phase(opt: Option<&PhaseResult>, f: impl FnOnce(&PhaseResult) -> String) -> String {
    match opt {
        Some(p) => f(p),
        None => "-".to_string(),
    }
}

fn print_phase_table(
    title: &str,
    airlock: Option<&PhaseResult>,
    motor: Option<&PhaseResult>,
) {
    let sep = "+------------------------------+-----------------------+-----------------------+";
    println!("\n{sep}");
    println!("| {:<28} | {:<21} | {:<21} |", title, "Airlock (Linux L1)", "Motor OS VMM (L1)");
    println!("{sep}");

    let rows: Vec<(&str, String, String)> = vec![
        (
            "Boot wall / med / max (ms)",
            fmt_opt_phase(airlock, |p| {
                format!("{:.0} / {:.0} / {:.0}", p.boot_wall_ms, p.boot_med_ms, p.boot_max_ms)
            }),
            fmt_opt_phase(motor, |p| {
                format!("{:.0} / {:.0} / {:.0}", p.boot_wall_ms, p.boot_med_ms, p.boot_max_ms)
            }),
        ),
        (
            "Boot CPU L0 / L1 (s)",
            fmt_opt_phase(airlock, |p| {
                format!("{:.2} / {:.2}", p.l0_boot_cpu_s, p.l1_boot_cpu_ms / 1000.0)
            }),
            fmt_opt_phase(motor, |p| {
                format!("{:.2} / {:.2}", p.l0_boot_cpu_s, p.l1_boot_cpu_ms / 1000.0)
            }),
        ),
        (
            "Idle CPU L0 (%/1core)",
            fmt_opt_phase(airlock, |p| format!("{:.2}%", p.l0_steady_pct_1core())),
            fmt_opt_phase(motor, |p| format!("{:.2}%", p.l0_steady_pct_1core())),
        ),
        (
            "Idle CPU L1 (%/1core)",
            fmt_opt_phase(airlock, |p| format!("{:.2}%", p.l1_steady_pct_1core())),
            fmt_opt_phase(motor, |p| format!("{:.2}%", p.l1_steady_pct_1core())),
        ),
        (
            "Idle CPU/VM L0 / L1 (%)",
            fmt_opt_phase(airlock, |p| {
                let n = p.count.max(1) as f64;
                format!(
                    "{:.2}% / {:.2}%",
                    p.l0_steady_pct_1core() / n,
                    p.l1_steady_pct_1core() / n
                )
            }),
            fmt_opt_phase(motor, |p| {
                let n = p.count.max(1) as f64;
                format!(
                    "{:.2}% / {:.2}%",
                    p.l0_steady_pct_1core() / n,
                    p.l1_steady_pct_1core() / n
                )
            }),
        ),
        (
            "Mem steady L0 RSS (MiB)",
            fmt_opt_phase(airlock, |p| format!("{:.1}", p.l0_rss_med_kib as f64 / 1024.0)),
            fmt_opt_phase(motor, |p| format!("{:.1}", p.l0_rss_med_kib as f64 / 1024.0)),
        ),
        (
            "Mem delta L0 RSS/PSS (MiB)",
            fmt_opt_phase(airlock, |p| {
                format!("{:.1} / {:.1}", p.l0_rss_delta_mib(), p.l0_pss_delta_mib())
            }),
            fmt_opt_phase(motor, |p| {
                format!("{:.1} / {:.1}", p.l0_rss_delta_mib(), p.l0_pss_delta_mib())
            }),
        ),
        (
            "Mem delta L1 total (MiB)",
            fmt_opt_phase(airlock, |p| format!("{:.1}", p.l1_mem_delta_mib())),
            fmt_opt_phase(motor, |p| format!("{:.1}", p.l1_mem_delta_mib())),
        ),
        (
            "Mem/VM L0 PSS / L1 (MiB)",
            fmt_opt_phase(airlock, |p| {
                let n = p.count.max(1) as f64;
                format!("{:.1} / {:.1}", p.l0_pss_delta_mib() / n, p.l1_mem_delta_mib() / n)
            }),
            fmt_opt_phase(motor, |p| {
                let n = p.count.max(1) as f64;
                format!("{:.1} / {:.1}", p.l0_pss_delta_mib() / n, p.l1_mem_delta_mib() / n)
            }),
        ),
        (
            "L1 mem after shut (MiB)",
            fmt_opt_phase(airlock, |p| format!("{:.1}", p.l1_mem_after_kib as f64 / 1024.0)),
            fmt_opt_phase(motor, |p| format!("{:.1}", p.l1_mem_after_kib as f64 / 1024.0)),
        ),
        (
            "Shutdown wall / ok (ms)",
            fmt_opt_phase(airlock, |p| {
                format!("{:.0} ({}/{})", p.shutdown_wall_ms, p.ok_shutdown, p.count)
            }),
            fmt_opt_phase(motor, |p| {
                format!("{:.0} ({}/{})", p.shutdown_wall_ms, p.ok_shutdown, p.count)
            }),
        ),
    ];

    for (metric, a, m) in rows {
        println!("| {:<28} | {:<21} | {:<21} |", metric, a, m);
    }
    println!("{sep}");
}

pub fn print_comparison_report(
    cfg: &BenchConfig,
    airlock: Option<&L1RunResult>,
    motor: Option<&L1RunResult>,
) {
    println!("\n=== Airlock (Linux Ring-0 + Ring-3) vs Motor OS VMM Benchmark ===");
    println!(
        "L1: {} vCPU, {} MiB RAM (L0: cloud-hypervisor-static)",
        cfg.l1_vcpus, cfg.l1_mem_mib
    );
    println!(
        "L2: {} concurrent VMs/phase ({} vCPU, {} MiB RAM), steady sample: {}s",
        cfg.num_vms, cfg.l2_vcpus, cfg.l2_mem_mib, cfg.sample_secs
    );
    if let Some(a) = airlock {
        println!(
            "Airlock L1 boot:  {:.2}s | base L0 RSS={:.1} MiB PSS={:.1} MiB | base L1 used={:.1} MiB",
            a.l1_boot_s,
            a.l0_base_rss_kib as f64 / 1024.0,
            a.l0_base_pss_kib as f64 / 1024.0,
            a.l1_base_mem_used_kib as f64 / 1024.0,
        );
    }
    if let Some(m) = motor {
        println!(
            "Motor OS L1 boot: {:.2}s | base L0 RSS={:.1} MiB PSS={:.1} MiB | base L1 used={:.1} MiB",
            m.l1_boot_s,
            m.l0_base_rss_kib as f64 / 1024.0,
            m.l0_base_pss_kib as f64 / 1024.0,
            m.l1_base_mem_used_kib as f64 / 1024.0,
        );
    }

    let linux_title = format!("Metric ({}x L2 Linux)", cfg.num_vms);
    print_phase_table(
        &linux_title,
        airlock.and_then(|r| r.phases.get("linux")),
        motor.and_then(|r| r.phases.get("linux")),
    );

    if cfg.pvh_image.is_some() {
        let pvh_title = format!("Metric ({}x L2 PVH)", cfg.num_vms);
        print_phase_table(
            &pvh_title,
            airlock.and_then(|r| r.phases.get("pvh")),
            motor.and_then(|r| r.phases.get("pvh")),
        );
    } else {
        println!(
            "\nNote: PVH unikernel phase skipped (set PVH_IMAGE to enable)."
        );
    }
    let _ = io::stdout().flush();
}

pub fn run_airlock_vs_motor_benchmark(cfg: &BenchConfig) -> (Option<L1RunResult>, Option<L1RunResult>) {
    let airlock_res = match cfg.target {
        L1Target::Airlock | L1Target::Both => Some(run_airlock_l1(cfg)),
        L1Target::Motor => None,
    };
    let motor_res = match cfg.target {
        L1Target::Motor | L1Target::Both => Some(run_motor_os_l1(cfg)),
        L1Target::Airlock => None,
    };

    for (name, res) in [("Airlock", &airlock_res), ("Motor OS", &motor_res)] {
        if let Some(r) = res {
            let linux = r
                .phases
                .get("linux")
                .unwrap_or_else(|| panic!("{name}: missing linux phase results"));
            assert_eq!(linux.ok_boot, cfg.num_vms, "{name}: linux boot count mismatch");
            assert_eq!(linux.alive, cfg.num_vms, "{name}: linux alive count mismatch");
            assert_eq!(
                linux.ok_shutdown, cfg.num_vms,
                "{name}: linux clean shutdown count mismatch"
            );
            if cfg.pvh_image.is_some() {
                let pvh = r
                    .phases
                    .get("pvh")
                    .unwrap_or_else(|| panic!("{name}: missing pvh phase results"));
                assert_eq!(pvh.ok_boot, cfg.num_vms, "{name}: pvh boot count mismatch");
                assert_eq!(pvh.alive, cfg.num_vms, "{name}: pvh alive count mismatch");
                assert_eq!(
                    pvh.ok_shutdown, cfg.num_vms,
                    "{name}: pvh clean shutdown count mismatch"
                );
            }
        }
    }

    print_comparison_report(cfg, airlock_res.as_ref(), motor_res.as_ref());
    (airlock_res, motor_res)
}
