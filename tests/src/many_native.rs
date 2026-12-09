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

//! Native bare-metal Rust L0 harness for `run-many-native-vms.sh`.
//!
//! Replaces the inline `python3` PTY + `/proc` + sysfs + `dmesg` sampler so
//! native multi-VM benchmarks run on minimal hosts without Python (e.g. minimal
//! initramfs hosts).

use std::collections::{BTreeMap, HashMap};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::many_nested::{
    count_online_cpus, fmt_opt_str, fmt_py_float, json_escape, parse_kb_fields_from_str,
    read_smaps_rollup_kb, round_n, open_pty_with,
};

const BOOT_MARKER: &[u8] = b"BusyBox initramfs booted successfully";

const AIRLOCK_STAT_NAMES: &[&str] = &[
    "stage2_faults_2m",
    "stage2_faults_4k",
    "cwasm_cache_hits",
    "cwasm_cache_misses",
    "linmem_committed_kib",
    "fpu_lazy_hits",
    "fpu_lazy_misses",
    "halt_poll_hits",
    "halt_poll_misses",
];

const HALT_POLL_PARAM_NAMES: &[&str] = &[
    "halt_poll_ns",
    "halt_poll_ns_grow",
    "halt_poll_ns_grow_start",
    "halt_poll_ns_shrink",
];

const BAD_DMESG_PATTERNS: &[&str] = &[
    "Kernel panic",
    "Oops:",
    "BUG:",
    "WARNING:",
    "KASAN:",
    "UBSAN:",
    "soft lockup",
    "hung_task",
    "Call Trace:",
    "general protection",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum VmKind {
    Airlock,
    Kvm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NativeArgs {
    mode: String,
    num_vms: usize,
    vcpus: usize,
    ram: String,
    batch_size: usize,
    sample_secs: u64,
    boot_timeout_secs: u64,
    guest_kernel: String,
    guest_initrd: String,
    vmm_io_bin: String,
    chv_bin: String,
    out_json: String,
    work_tmpdir: String,
}

fn next_flag_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    assert!(*i < args.len(), "missing value for {flag}");
    &args[*i]
}

fn parse_native_args(args: &[String]) -> NativeArgs {
    let mut mode = "mixed".to_string();
    let mut num_vms = 128usize;
    let mut vcpus = 2usize;
    let mut ram = "256M".to_string();
    let mut batch_size = 16usize;
    let mut sample_secs = 30u64;
    let mut boot_timeout_secs = 120u64;
    let mut guest_kernel: Option<String> = None;
    let mut guest_initrd: Option<String> = None;
    let mut vmm_io_bin = String::new();
    let mut chv_bin = String::new();
    let mut out_json: Option<String> = None;
    let mut work_tmpdir = "/tmp".to_string();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some((k, v)) = arg.split_once('=') {
            match k {
                "--mode" => mode = v.to_string(),
                "--num-vms" => num_vms = v.parse().expect("invalid --num-vms"),
                "--vcpus" => vcpus = v.parse().expect("invalid --vcpus"),
                "--ram" => ram = v.to_string(),
                "--batch-size" => batch_size = v.parse().expect("invalid --batch-size"),
                "--sample-secs" => sample_secs = v.parse().expect("invalid --sample-secs"),
                "--boot-timeout" => {
                    boot_timeout_secs = v.parse().expect("invalid --boot-timeout")
                }
                "--guest-kernel" => guest_kernel = Some(v.to_string()),
                "--guest-initrd" => guest_initrd = Some(v.to_string()),
                "--vmm-io-bin" => vmm_io_bin = v.to_string(),
                "--chv-bin" => chv_bin = v.to_string(),
                "--out-json" => out_json = Some(v.to_string()),
                "--work-tmpdir" => work_tmpdir = v.to_string(),
                other => panic!("run-many-native: unknown argument '{other}'"),
            }
        } else {
            match arg {
                "--mode" => mode = next_flag_val(args, &mut i, "--mode").to_string(),
                "--num-vms" => {
                    num_vms = next_flag_val(args, &mut i, "--num-vms")
                        .parse()
                        .expect("invalid --num-vms");
                }
                "--vcpus" => {
                    vcpus = next_flag_val(args, &mut i, "--vcpus")
                        .parse()
                        .expect("invalid --vcpus");
                }
                "--ram" => ram = next_flag_val(args, &mut i, "--ram").to_string(),
                "--batch-size" => {
                    batch_size = next_flag_val(args, &mut i, "--batch-size")
                        .parse()
                        .expect("invalid --batch-size");
                }
                "--sample-secs" => {
                    sample_secs = next_flag_val(args, &mut i, "--sample-secs")
                        .parse()
                        .expect("invalid --sample-secs");
                }
                "--boot-timeout" => {
                    boot_timeout_secs = next_flag_val(args, &mut i, "--boot-timeout")
                        .parse()
                        .expect("invalid --boot-timeout");
                }
                "--guest-kernel" => {
                    guest_kernel = Some(next_flag_val(args, &mut i, "--guest-kernel").to_string())
                }
                "--guest-initrd" => {
                    guest_initrd = Some(next_flag_val(args, &mut i, "--guest-initrd").to_string())
                }
                "--vmm-io-bin" => {
                    vmm_io_bin = next_flag_val(args, &mut i, "--vmm-io-bin").to_string()
                }
                "--chv-bin" => chv_bin = next_flag_val(args, &mut i, "--chv-bin").to_string(),
                "--out-json" => {
                    out_json = Some(next_flag_val(args, &mut i, "--out-json").to_string())
                }
                "--work-tmpdir" => {
                    work_tmpdir = next_flag_val(args, &mut i, "--work-tmpdir").to_string()
                }
                other => panic!("run-many-native: unknown argument '{other}'"),
            }
        }
        i += 1;
    }

    assert!(
        matches!(mode.as_str(), "airlock" | "kvm" | "mixed"),
        "invalid --mode '{mode}'"
    );
    assert!(num_vms >= 1, "--num-vms must be >= 1");
    assert!(vcpus >= 1, "--vcpus must be >= 1");
    assert!(batch_size >= 1, "--batch-size must be >= 1");
    assert!(sample_secs >= 1, "--sample-secs must be >= 1");
    assert!(boot_timeout_secs >= 1, "--boot-timeout must be >= 1");

    NativeArgs {
        mode,
        num_vms,
        vcpus,
        ram,
        batch_size,
        sample_secs,
        boot_timeout_secs,
        guest_kernel: guest_kernel.expect("missing --guest-kernel"),
        guest_initrd: guest_initrd.expect("missing --guest-initrd"),
        vmm_io_bin,
        chv_bin,
        out_json: out_json.expect("missing --out-json"),
        work_tmpdir,
    }
}

fn raise_nofile_limit(num_vms: usize) {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let min_need = (8192u64).max((num_vms as u64).saturating_mul(16)) as libc::rlim_t;
    let want = rl.rlim_cur.max(rl.rlim_max.min(min_need));
    if want > rl.rlim_cur {
        rl.rlim_cur = want;
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

fn kernel_release() -> String {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } == 0 {
        unsafe { CStr::from_ptr(uts.release.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    } else {
        "unknown".to_string()
    }
}

fn read_uptime_s() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn parse_proc_stat_cpu_str(contents: &str) -> (u64, u64) {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let vals: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|x| x.parse::<u64>().ok())
                .collect();
            if vals.len() >= 4 {
                let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
                let total: u64 = vals.iter().take(8).copied().sum();
                return (total.saturating_sub(idle), total);
            }
        }
    }
    (0, 0)
}

fn read_proc_stat_cpu() -> (u64, u64) {
    fs::read_to_string("/proc/stat")
        .map(|s| parse_proc_stat_cpu_str(&s))
        .unwrap_or((0, 0))
}

fn parse_pid_stat_str(raw: &str) -> Option<(&str, u64, u64)> {
    let lp = raw.find('(')?;
    let rp = raw.rfind(')')?;
    if rp <= lp {
        return None;
    }
    let comm = &raw[lp + 1..rp];
    let fields: Vec<&str> = raw.get(rp + 2..)?.split_whitespace().collect();
    if fields.len() < 18 {
        return None;
    }
    let utime: u64 = fields[11].parse().ok()?;
    let stime: u64 = fields[12].parse().ok()?;
    let num_threads: u64 = fields[17].parse().ok()?;
    Some((comm, utime + stime, num_threads))
}

fn read_pid_stat(pid: u32) -> Option<(String, u64, u64)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (comm, ticks, thr) = parse_pid_stat_str(&raw)?;
    Some((comm.to_string(), ticks, thr))
}

/// Sums CPU ticks across `/proc/<pid>/task/*/stat`, falling back to
/// `/proc/<pid>/stat` when task enumeration is unavailable.
fn read_proc_task_ticks(pid: u32) -> (u64, u64) {
    let process_fallback = read_pid_stat(pid).map(|(_, t, thr)| (t, thr)).unwrap_or((0, 0));
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return process_fallback;
    };
    let mut sum_ticks = 0u64;
    let mut thr_count = 0u64;
    for ent in entries.flatten() {
        let Ok(raw) = fs::read_to_string(ent.path().join("stat")) else {
            continue;
        };
        if let Some((_, t, _)) = parse_pid_stat_str(&raw) {
            sum_ticks += t;
            thr_count += 1;
        }
    }
    // Keep process total if it exceeds task sum (e.g. if short-lived threads exited).
    (
        process_fallback.0.max(sum_ticks),
        process_fallback.1.max(thr_count),
    )
}

fn list_airlock_kthread_ticks() -> HashMap<u32, u64> {
    let mut ticks = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return ticks;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        let Ok(pid) = s.parse::<u32>() else {
            continue;
        };
        let Some((comm, t, _)) = read_pid_stat(pid) else {
            continue;
        };
        if comm.starts_with("airlock-vcpu/") || comm.starts_with("airlock-rx/") {
            ticks.insert(pid, t);
        }
    }
    ticks
}

fn read_meminfo_kb() -> BTreeMap<String, u64> {
    let raw = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    parse_kb_fields_from_str(
        &raw,
        &[
            "MemTotal",
            "MemAvailable",
            "Shmem",
            "AnonPages",
            "Slab",
            "PageTables",
        ],
    )
}

fn read_airlock_params() -> BTreeMap<String, i64> {
    let mut res = BTreeMap::new();
    let base = Path::new("/sys/module/airlock/parameters");
    if !base.is_dir() {
        return res;
    }
    for &name in AIRLOCK_STAT_NAMES.iter().chain(HALT_POLL_PARAM_NAMES.iter()) {
        if let Ok(raw) = fs::read_to_string(base.join(name)) {
            if let Ok(val) = raw.trim().parse::<i64>() {
                res.insert(name.to_string(), val);
            }
        }
    }
    res
}

fn read_dmesg_raw() -> Option<String> {
    let out = Command::new("dmesg").output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn filter_dmesg_since(raw: &str, min_ts: f64) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                if let Ok(ts) = rest[..end].trim().parse::<f64>() {
                    if ts >= min_ts {
                        out.push(line.to_string());
                    }
                }
            }
        }
    }
    out
}

fn dir_size_kb(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                total += meta.len();
            }
        }
    }
    total.div_ceil(1024)
}

fn run_dir_tmpfs_size_kb(run_dir: &Path) -> u64 {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return 0;
    };
    let run_str = run_dir.to_string_lossy();
    let mut best_len = 0usize;
    let mut is_tmpfs = false;
    for line in mounts.lines() {
        let mut it = line.split_whitespace();
        let Some(_src) = it.next() else { continue };
        let Some(mp) = it.next() else { continue };
        let Some(fstype) = it.next() else { continue };
        if run_str.starts_with(mp) && mp.len() > best_len {
            best_len = mp.len();
            is_tmpfs = fstype == "tmpfs";
        }
    }
    if is_tmpfs { dir_size_kb(run_dir) } else { 0 }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

struct SummaryStats {
    count: usize,
    median: f64,
    p95: f64,
    max: f64,
    mean: f64,
}

fn summarize_ms(vals: &[f64]) -> SummaryStats {
    if vals.is_empty() {
        return SummaryStats {
            count: 0,
            median: 0.0,
            p95: 0.0,
            max: 0.0,
            mean: 0.0,
        };
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    let median = if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    };
    let p95_pos = n as f64 * 0.95;
    let adjust = if p95_pos == p95_pos.trunc() { 1 } else { 0 };
    let p95_idx = (p95_pos.trunc() as usize)
        .saturating_sub(adjust)
        .min(n - 1);
    let mean = s.iter().sum::<f64>() / n as f64;
    SummaryStats {
        count: n,
        median: round_n(median, 1),
        p95: round_n(s[p95_idx], 1),
        max: round_n(s[n - 1], 1),
        mean: round_n(mean, 1),
    }
}

struct RunDirGuard(PathBuf);

impl Drop for RunDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct NativeVm {
    idx: usize,
    kind: VmKind,
    master_file: Option<File>,
    proc: Option<Child>,
    buf: Vec<u8>,
    still_alive_scan_from: usize,
    t_launch: Instant,
    t_boot: Option<Instant>,
    t_alive: Option<Instant>,
    t_still_alive: Option<Instant>,
    t_shut_req: Option<Instant>,
    t_shut_done: Option<Instant>,
    exit_code: Option<i32>,
    steady_start_ticks: u64,
    log_path: PathBuf,
}

impl NativeVm {
    fn new(idx: usize, kind: VmKind, run_dir: &Path) -> Self {
        Self {
            idx,
            kind,
            master_file: None,
            proc: None,
            buf: Vec::new(),
            still_alive_scan_from: 0,
            t_launch: Instant::now(),
            t_boot: None,
            t_alive: None,
            t_still_alive: None,
            t_shut_req: None,
            t_shut_done: None,
            exit_code: None,
            steady_start_ticks: 0,
            log_path: run_dir.join(format!("vmm-{idx}.log")),
        }
    }

    fn start(&mut self, cfg: &NativeArgs, run_dir: &Path) {
        let (master_file, slave_fd) = open_pty_with(true, true);
        let slave_dup0 = unsafe { libc::dup(slave_fd) };
        let slave_dup1 = unsafe { libc::dup(slave_fd) };
        let slave_dup2 = unsafe { libc::dup(slave_fd) };
        assert!(
            slave_dup0 >= 0 && slave_dup1 >= 0 && slave_dup2 >= 0,
            "dup(slave_fd) failed for VM {}",
            self.idx
        );

        let mut cmd = match self.kind {
            VmKind::Airlock => {
                let toml_path = run_dir.join(format!("vm-{}.toml", self.idx));
                let body = format!(
                    "log_file = {}\n\
                     log_level = \"warn\"\n\
                     kernel = {}\n\
                     initramfs = {}\n\
                     cmd_line = \"console=ttyS0 rdinit=/init quiet\"\n\
                     num_cpus = {}\n\
                     mem_size = {}\n\
                     blk = []\n",
                    json_escape(&self.log_path.to_string_lossy()),
                    json_escape(&cfg.guest_kernel),
                    json_escape(&cfg.guest_initrd),
                    cfg.vcpus,
                    json_escape(&cfg.ram),
                );
                fs::write(&toml_path, body)
                    .unwrap_or_else(|e| panic!("failed to write '{}': {e}", toml_path.display()));
                let mut c = Command::new(&cfg.vmm_io_bin);
                c.arg("--airlock").arg("-c").arg(&toml_path);
                c
            }
            VmKind::Kvm => {
                let mut c = Command::new(&cfg.chv_bin);
                c.args([
                    "--cpus",
                    &format!("boot={}", cfg.vcpus),
                    "--memory",
                    &format!("size={},thp=on", cfg.ram),
                    "--console",
                    "off",
                    "--serial",
                    "tty",
                    "--log-file",
                ])
                .arg(&self.log_path)
                .args(["--kernel", &cfg.guest_kernel])
                .args(["--initramfs", &cfg.guest_initrd])
                .args(["--cmdline", "console=ttyS0 rdinit=/init quiet"]);
                c
            }
        };

        unsafe {
            cmd.stdin(Stdio::from_raw_fd(slave_dup0))
                .stdout(Stdio::from_raw_fd(slave_dup1))
                .stderr(Stdio::from_raw_fd(slave_dup2));
        }

        self.t_launch = Instant::now();
        let child = cmd.spawn().unwrap_or_else(|e| {
            unsafe { libc::close(slave_fd) };
            panic!("failed to spawn VM {}: {e}", self.idx);
        });
        unsafe { libc::close(slave_fd) };
        self.master_file = Some(master_file);
        self.proc = Some(child);
    }

    fn master_fd(&self) -> RawFd {
        self.master_file.as_ref().map_or(-1, |f| f.as_raw_fd())
    }

    fn drain_output(&mut self) {
        let fd = self.master_fd();
        if fd < 0 {
            return;
        }
        let mut chunk = [0u8; 65536];
        loop {
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                self.buf.extend_from_slice(&chunk[..n as usize]);
                if self.buf.len() > 262144 {
                    let drop_len = self.buf.len() - 131072;
                    self.buf.drain(..drop_len);
                    self.still_alive_scan_from =
                        self.still_alive_scan_from.saturating_sub(drop_len);
                }
            } else {
                break;
            }
        }
    }

    fn write_console(&self, bytes: &[u8]) {
        let fd = self.master_fd();
        if fd < 0 {
            return;
        }
        let mut off = 0;
        while off < bytes.len() {
            let n = unsafe {
                libc::write(fd, bytes[off..].as_ptr().cast(), bytes.len() - off)
            };
            if n > 0 {
                off += n as usize;
            } else {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                break;
            }
        }
    }

    fn close_master(&mut self) {
        self.master_file.take();
    }
}

impl Drop for NativeVm {
    fn drop(&mut self) {
        if let Some(mut child) = self.proc.take() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.master_file.take();
    }
}

fn drain_all(vms: &mut [NativeVm], timeout_ms: i32) {
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(vms.len());
    let mut idx_map: Vec<usize> = Vec::with_capacity(vms.len());
    for (i, vm) in vms.iter().enumerate() {
        let fd = vm.master_fd();
        if fd >= 0 {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx_map.push(i);
        }
    }
    if pfds.is_empty() {
        std::thread::sleep(Duration::from_millis(timeout_ms.max(1) as u64));
        return;
    }
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc > 0 {
        for (slot, pfd) in pfds.iter().enumerate() {
            if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                vms[idx_map[slot]].drain_output();
            }
        }
    }
}

fn kind_name(k: VmKind) -> &'static str {
    match k {
        VmKind::Airlock => "airlock",
        VmKind::Kvm => "kvm",
    }
}

fn vm_kind_for_idx(mode: &str, idx: usize) -> VmKind {
    match mode {
        "airlock" => VmKind::Airlock,
        "kvm" => VmKind::Kvm,
        _ => {
            if idx % 2 == 1 {
                VmKind::Airlock
            } else {
                VmKind::Kvm
            }
        }
    }
}

fn write_summary_stats_json<W: Write>(
    w: &mut W,
    indent: &str,
    s: &SummaryStats,
) -> io::Result<()> {
    let inner = format!("{indent}  ");
    writeln!(w, "{{")?;
    writeln!(w, "{inner}\"count\": {},", s.count)?;
    writeln!(w, "{inner}\"median\": {},", fmt_py_float(s.median))?;
    writeln!(w, "{inner}\"p95\": {},", fmt_py_float(s.p95))?;
    writeln!(w, "{inner}\"max\": {},", fmt_py_float(s.max))?;
    writeln!(w, "{inner}\"mean\": {}", fmt_py_float(s.mean))?;
    write!(w, "{indent}}}")
}

pub fn run_many_native(args: &[String]) {
    let cfg = parse_native_args(args);
    raise_nofile_limit(cfg.num_vms);

    let raw_clk = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let clk_tck = if raw_clk > 0 { raw_clk as f64 } else { 100.0 };
    let host_cpus = count_online_cpus();
    let krelease = kernel_release();

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let run_dir = PathBuf::from(&cfg.work_tmpdir).join(format!(
        "many-native-{}-{}-{}-{stamp}",
        cfg.mode,
        cfg.num_vms,
        std::process::id()
    ));
    fs::create_dir_all(&run_dir)
        .unwrap_or_else(|e| panic!("failed to create '{}': {e}", run_dir.display()));
    let _run_dir_guard = RunDirGuard(run_dir.clone());

    let uptime_before = read_uptime_s();
    let dmesg_initial = read_dmesg_raw().unwrap_or_default();
    let arbiter_line = dmesg_initial
        .lines()
        .rev()
        .find(|line| line.contains("airlock: loaded "))
        .map(str::to_string);
    let arbiter_active = arbiter_line
        .as_deref()
        .is_some_and(|l| l.contains("x86/virt arbiter active"));
    if cfg.mode == "mixed" && !arbiter_active {
        panic!("Mixed mode requires x86/virt arbiter active (dmesg line: {arbiter_line:?})");
    }

    let mem_base = read_meminfo_kb();
    let mem_total_kb = mem_base.get("MemTotal").copied().unwrap_or(0);
    let mem_used_base_kb = mem_total_kb.saturating_sub(mem_base.get("MemAvailable").copied().unwrap_or(0));
    let shmem_base_kb = mem_base.get("Shmem").copied().unwrap_or(0);
    let anon_base_kb = mem_base.get("AnonPages").copied().unwrap_or(0);
    let slab_base_kb = mem_base.get("Slab").copied().unwrap_or(0);
    let pt_base_kb = mem_base.get("PageTables").copied().unwrap_or(0);
    let airlock_params_before = read_airlock_params();
    let kthreads_before = list_airlock_kthread_ticks();
    let (host_busy_b0, _) = read_proc_stat_cpu();

    println!("================================================================================");
    println!(
        "NATIVE BARE-METAL BENCHMARK (Rust): mode={} num_vms={} ({} vCPU, {}) batch={} sample={}s host={} cpus={}",
        cfg.mode, cfg.num_vms, cfg.vcpus, cfg.ram, cfg.batch_size, cfg.sample_secs, krelease, host_cpus
    );
    println!("================================================================================");
    let _ = io::stdout().flush();

    let mut vms: Vec<NativeVm> = Vec::with_capacity(cfg.num_vms);
    let t_start = Instant::now();

    // 1. Wave boot
    let boot_timeout = Duration::from_secs(cfg.boot_timeout_secs);
    for wave_start in (1..=cfg.num_vms).step_by(cfg.batch_size) {
        let wave_end = cfg.num_vms.min(wave_start + cfg.batch_size - 1);
        let base_idx = vms.len();
        for idx in wave_start..=wave_end {
            let mut vm = NativeVm::new(idx, vm_kind_for_idx(&cfg.mode, idx), &run_dir);
            vm.start(&cfg, &run_dir);
            vms.push(vm);
        }

        let wave_deadline = Instant::now() + boot_timeout;
        loop {
            let wave_slice = &mut vms[base_idx..];
            drain_all(wave_slice, 10);
            let now = Instant::now();
            let mut pending = 0usize;
            for vm in wave_slice.iter_mut() {
                if vm.t_boot.is_some() {
                    continue;
                }
                if contains_subslice(&vm.buf, BOOT_MARKER) {
                    vm.t_boot = Some(now);
                } else if let Some(status) = vm.proc.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    vm.drain_output();
                    let tail_start = vm.buf.len().saturating_sub(1024);
                    let tail = String::from_utf8_lossy(&vm.buf[tail_start..]);
                    let log_raw = fs::read_to_string(&vm.log_path).unwrap_or_default();
                    let log_tail = &log_raw[log_raw.len().saturating_sub(1024)..];
                    panic!(
                        "VM {} ({}) exited early rc={}\n--- console ---\n{tail}\n--- log ---\n{log_tail}",
                        vm.idx,
                        kind_name(vm.kind),
                        status.code().unwrap_or(-1)
                    );
                } else {
                    pending += 1;
                }
            }
            if pending == 0 {
                break;
            }
            if now > wave_deadline {
                let mut diag = String::new();
                for vm in wave_slice.iter().filter(|v| v.t_boot.is_none()).take(5) {
                    let s = vm.buf.len().saturating_sub(300);
                    diag.push_str(&format!(
                        "VM {} ({}): {:?}\n",
                        vm.idx,
                        kind_name(vm.kind),
                        String::from_utf8_lossy(&vm.buf[s..])
                    ));
                }
                panic!("Wave {wave_start}-{wave_end} timed out:\n{diag}");
            }
        }
        println!("[native] WAVE_READY done={wave_end}/{}", cfg.num_vms);
        let _ = io::stdout().flush();
    }

    // 2. Interactive serial liveness verification right after boot
    for vm in &vms {
        let cmd = format!(
            "echo \"ALIVE_VM_{}_CPUS=$(grep -c ^processor /proc/cpuinfo)\"\n",
            vm.idx
        );
        vm.write_console(cmd.as_bytes());
    }

    let verify_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        drain_all(&mut vms, 10);
        let now = Instant::now();
        let mut pending = 0usize;
        for vm in &mut vms {
            if vm.t_alive.is_some() {
                continue;
            }
            let expected = format!("ALIVE_VM_{}_CPUS={}", vm.idx, cfg.vcpus);
            if contains_subslice(&vm.buf, expected.as_bytes()) {
                vm.t_alive = Some(now);
            } else if let Some(status) = vm.proc.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                panic!(
                    "VM {} ({}) died during boot liveness check rc={}",
                    vm.idx,
                    kind_name(vm.kind),
                    status.code().unwrap_or(-1)
                );
            } else {
                pending += 1;
            }
        }
        if pending == 0 {
            break;
        }
        if now > verify_deadline {
            let stuck: Vec<usize> = vms
                .iter()
                .filter(|v| v.t_alive.is_none())
                .map(|v| v.idx)
                .take(10)
                .collect();
            panic!("Boot liveness check timed out for VMs: {stuck:?}");
        }
    }

    let boot_wall_s = Instant::now().duration_since(t_start).as_secs_f64();

    // Snapshot boot CPU & start of steady-state window
    let (host_busy_b1, _) = read_proc_stat_cpu();
    let kthreads_b1 = list_airlock_kthread_ticks();
    let mut air_user_boot_ticks = 0u64;
    let mut kvm_boot_ticks = 0u64;
    for vm in &mut vms {
        let pid = vm.proc.as_ref().map_or(0, Child::id);
        let (t, _) = read_proc_task_ticks(pid);
        vm.steady_start_ticks = t;
        match vm.kind {
            VmKind::Airlock => air_user_boot_ticks += t,
            VmKind::Kvm => kvm_boot_ticks += t,
        }
    }
    let air_kthread_boot_ticks: u64 = kthreads_b1
        .iter()
        .map(|(pid, &t)| t.saturating_sub(kthreads_before.get(pid).copied().unwrap_or(0)))
        .sum();
    let air_total_boot_ticks = air_user_boot_ticks + air_kthread_boot_ticks;

    // 3. Steady-state idle sampling window
    let t_steady_start = Instant::now();
    let (host_busy_s0, _) = read_proc_stat_cpu();
    let sample_dur = Duration::from_secs(cfg.sample_secs);
    std::thread::sleep(sample_dur / 2);

    let mem_now = read_meminfo_kb();
    let airlock_params_steady = read_airlock_params();
    let mut air_user_pss_kb = 0u64;
    let mut air_user_rss_kb = 0u64;
    let mut air_user_ahp_kb = 0u64;
    let mut air_user_threads = 0u64;
    let mut kvm_pss_kb = 0u64;
    let mut kvm_rss_kb = 0u64;
    let mut kvm_ahp_kb = 0u64;
    let mut kvm_threads = 0u64;

    for vm in &vms {
        let pid = vm.proc.as_ref().map_or(0, Child::id);
        let (_, nthr) = read_proc_task_ticks(pid);
        let (pss, rss, ahp) = read_smaps_rollup_kb(pid);
        match vm.kind {
            VmKind::Airlock => {
                air_user_pss_kb += pss;
                air_user_rss_kb += rss;
                air_user_ahp_kb += ahp;
                air_user_threads += nthr;
            }
            VmKind::Kvm => {
                kvm_pss_kb += pss;
                kvm_rss_kb += rss;
                kvm_ahp_kb += ahp;
                kvm_threads += nthr;
            }
        }
    }
    let air_kthreads_count = list_airlock_kthread_ticks().len();

    let steady_target = t_steady_start + sample_dur;
    if let Some(rem) = steady_target.checked_duration_since(Instant::now()) {
        std::thread::sleep(rem);
    }

    let steady_wall_s = Instant::now()
        .duration_since(t_steady_start)
        .as_secs_f64()
        .max(1e-6);
    let (host_busy_s1, _) = read_proc_stat_cpu();
    let kthreads_s1 = list_airlock_kthread_ticks();

    let mut air_user_steady_ticks = 0u64;
    let mut kvm_steady_ticks = 0u64;
    for vm in &vms {
        let pid = vm.proc.as_ref().map_or(0, Child::id);
        let (t, _) = read_proc_task_ticks(pid);
        let dt = t.saturating_sub(vm.steady_start_ticks);
        match vm.kind {
            VmKind::Airlock => air_user_steady_ticks += dt,
            VmKind::Kvm => kvm_steady_ticks += dt,
        }
    }
    let air_kthread_steady_ticks: u64 = kthreads_s1
        .iter()
        .map(|(pid, &t)| t.saturating_sub(kthreads_b1.get(pid).copied().unwrap_or(0)))
        .sum();
    let air_total_steady_ticks = air_user_steady_ticks + air_kthread_steady_ticks;

    // 4. Post-steady liveness verification before clean shutdown
    drain_all(&mut vms, 1);
    for vm in &mut vms {
        vm.still_alive_scan_from = vm.buf.len();
        // Expand $(echo OK) inside the guest shell so terminal ECHO cannot spoof STILL_ALIVE_<idx>_OK.
        let cmd = format!("echo \"STILL_ALIVE_{}_$(echo OK)\"\n", vm.idx);
        vm.write_console(cmd.as_bytes());
    }
    let still_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        drain_all(&mut vms, 10);
        let now = Instant::now();
        let mut pending = 0usize;
        for vm in &mut vms {
            if vm.t_still_alive.is_some() {
                continue;
            }
            let expected = format!("STILL_ALIVE_{}_OK", vm.idx);
            let slice = vm.buf.get(vm.still_alive_scan_from..).unwrap_or(&[]);
            if contains_subslice(slice, expected.as_bytes()) {
                vm.t_still_alive = Some(now);
            } else if let Some(status) = vm.proc.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                panic!(
                    "VM {} ({}) died before post-steady liveness rc={}",
                    vm.idx,
                    kind_name(vm.kind),
                    status.code().unwrap_or(-1)
                );
            } else {
                pending += 1;
            }
        }
        if pending == 0 {
            break;
        }
        if now > still_deadline {
            let stuck: Vec<usize> = vms
                .iter()
                .filter(|v| v.t_still_alive.is_none())
                .map(|v| v.idx)
                .take(10)
                .collect();
            panic!("Post-steady STILL_ALIVE check timed out for VMs: {stuck:?}");
        }
    }
    println!("[native] STILL_ALIVE_OK count={}/{}", cfg.num_vms, cfg.num_vms);
    let _ = io::stdout().flush();

    // 5. Clean shutdown
    let t_shut_start = Instant::now();
    for vm in &mut vms {
        vm.t_shut_req = Some(Instant::now());
        vm.write_console(b"poweroff -f\n");
    }
    let shut_deadline = Instant::now() + Duration::from_secs(90);
    loop {
        drain_all(&mut vms, 10);
        let now = Instant::now();
        let mut pending = 0usize;
        for vm in &mut vms {
            if vm.t_shut_done.is_some() {
                continue;
            }
            if let Some(status) = vm.proc.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                vm.exit_code = Some(status.code().unwrap_or(-1));
                vm.t_shut_done = Some(now);
                vm.drain_output();
                vm.close_master();
            } else {
                pending += 1;
            }
        }
        if pending == 0 {
            break;
        }
        if now > shut_deadline {
            let stuck: Vec<usize> = vms
                .iter()
                .filter(|v| v.t_shut_done.is_none())
                .map(|v| v.idx)
                .take(10)
                .collect();
            panic!("Shutdown timed out for VMs: {stuck:?}");
        }
    }
    let shut_wall_s = Instant::now().duration_since(t_shut_start).as_secs_f64();

    // Wait briefly for kthreads to exit & linmem to drop to 0
    for _ in 0..50 {
        let p_after = read_airlock_params();
        if p_after.get("linmem_committed_kib").copied().unwrap_or(0) == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let airlock_params_after = read_airlock_params();

    // Check new dmesg lines (by kernel timestamp >= start_uptime - 1.0) for kernel defects
    let dmesg_after = read_dmesg_raw().unwrap_or_default();
    let new_dmesg = filter_dmesg_since(&dmesg_after, (uptime_before - 1.0).max(0.0));
    let dmesg_defects: Vec<String> = new_dmesg
        .into_iter()
        .filter(|ln| BAD_DMESG_PATTERNS.iter().any(|p| ln.contains(p)))
        .collect();

    // Aggregate metrics
    let air_vms: Vec<&NativeVm> = vms.iter().filter(|v| v.kind == VmKind::Airlock).collect();
    let kvm_vms: Vec<&NativeVm> = vms.iter().filter(|v| v.kind == VmKind::Kvm).collect();
    let air_n = air_vms.len();
    let kvm_n = kvm_vms.len();

    let run_dir_kb = run_dir_tmpfs_size_kb(&run_dir);
    let mem_used_now_kb =
        mem_total_kb.saturating_sub(mem_now.get("MemAvailable").copied().unwrap_or(0));
    let mem_used_delta_kb = mem_used_now_kb.saturating_sub(mem_used_base_kb);
    let shmem_delta_kb = mem_now
        .get("Shmem")
        .copied()
        .unwrap_or(0)
        .saturating_sub(shmem_base_kb)
        .saturating_sub(run_dir_kb);
    let anon_delta_kb = mem_now
        .get("AnonPages")
        .copied()
        .unwrap_or(0)
        .saturating_sub(anon_base_kb);
    let slab_delta_kb = mem_now
        .get("Slab")
        .copied()
        .unwrap_or(0)
        .saturating_sub(slab_base_kb);
    let pt_delta_kb = mem_now
        .get("PageTables")
        .copied()
        .unwrap_or(0)
        .saturating_sub(pt_base_kb);
    let slab_now_kb = mem_now.get("Slab").copied().unwrap_or(0);
    let pt_now_kb = mem_now.get("PageTables").copied().unwrap_or(0);

    let linmem_steady_kb = if air_n > 0 {
        airlock_params_steady
            .get("linmem_committed_kib")
            .copied()
            .unwrap_or(0)
            .max(0) as u64
    } else {
        0
    };
    let air_shmem_kb = if air_n > 0 { shmem_delta_kb } else { 0 };
    let air_est_mem_kb = air_user_pss_kb + air_shmem_kb + linmem_steady_kb;

    let air_boot_cpu_s = air_total_boot_ticks as f64 / clk_tck;
    let air_user_boot_s = air_user_boot_ticks as f64 / clk_tck;
    let air_kthread_boot_s = air_kthread_boot_ticks as f64 / clk_tck;
    let kvm_boot_cpu_s = kvm_boot_ticks as f64 / clk_tck;
    let host_boot_busy_s = host_busy_b1.saturating_sub(host_busy_b0) as f64 / clk_tck;

    let air_steady_cpu_s = air_total_steady_ticks as f64 / clk_tck;
    let kvm_steady_cpu_s = kvm_steady_ticks as f64 / clk_tck;
    let host_steady_busy_s = host_busy_s1.saturating_sub(host_busy_s0) as f64 / clk_tck;

    let air_steady_pct_1c = 100.0 * air_steady_cpu_s / steady_wall_s;
    let kvm_steady_pct_1c = 100.0 * kvm_steady_cpu_s / steady_wall_s;
    let host_steady_pct_1c = 100.0 * host_steady_busy_s / steady_wall_s;

    let mut airlock_deltas: Vec<(&str, i64)> = Vec::new();
    let mut linmem_after_cleanup_kib: i64 = 0;
    for &k in AIRLOCK_STAT_NAMES {
        if let Some(&val) = airlock_params_after.get(k) {
            if k == "linmem_committed_kib" {
                linmem_after_cleanup_kib = val;
                airlock_deltas.push(("linmem_steady_kib", linmem_steady_kb as i64));
                airlock_deltas.push(("linmem_after_cleanup_kib", val));
            } else {
                let prev = airlock_params_before.get(k).copied().unwrap_or(0);
                airlock_deltas.push((k, val - prev));
            }
        }
    }

    let air_boot_ms: Vec<f64> = air_vms
        .iter()
        .map(|v| v.t_boot.unwrap().duration_since(v.t_launch).as_secs_f64() * 1000.0)
        .collect();
    let air_shut_ms: Vec<f64> = air_vms
        .iter()
        .map(|v| {
            v.t_shut_done
                .unwrap()
                .duration_since(v.t_shut_req.unwrap())
                .as_secs_f64()
                * 1000.0
        })
        .collect();
    let kvm_boot_ms: Vec<f64> = kvm_vms
        .iter()
        .map(|v| v.t_boot.unwrap().duration_since(v.t_launch).as_secs_f64() * 1000.0)
        .collect();
    let kvm_shut_ms: Vec<f64> = kvm_vms
        .iter()
        .map(|v| {
            v.t_shut_done
                .unwrap()
                .duration_since(v.t_shut_req.unwrap())
                .as_secs_f64()
                * 1000.0
        })
        .collect();

    let air_boot_stats = summarize_ms(&air_boot_ms);
    let air_shut_stats = summarize_ms(&air_shut_ms);
    let kvm_boot_stats = summarize_ms(&kvm_boot_ms);
    let kvm_shut_stats = summarize_ms(&kvm_shut_ms);

    let air_alive_ok = air_vms.iter().filter(|v| v.t_alive.is_some()).count();
    let air_shut_ok = air_vms.iter().filter(|v| v.exit_code == Some(0)).count();
    let kvm_alive_ok = kvm_vms.iter().filter(|v| v.t_alive.is_some()).count();
    let kvm_shut_ok = kvm_vms.iter().filter(|v| v.exit_code == Some(0)).count();

    let air_boot_per_vm_ms = if air_n > 0 {
        round_n(1000.0 * air_boot_cpu_s / air_n as f64, 2)
    } else {
        0.0
    };
    let air_steady_per_vm_pct = if air_n > 0 {
        round_n(air_steady_pct_1c / air_n as f64, 4)
    } else {
        0.0
    };
    let air_est_total_mib = round_n(air_est_mem_kb as f64 / 1024.0, 2);
    let air_per_vm_est_mib = if air_n > 0 {
        round_n(air_est_mem_kb as f64 / 1024.0 / air_n as f64, 2)
    } else {
        0.0
    };
    let air_user_pss_mib = round_n(air_user_pss_kb as f64 / 1024.0, 2);
    let air_user_rss_mib = round_n(air_user_rss_kb as f64 / 1024.0, 2);
    let air_user_ahp_mib = round_n(air_user_ahp_kb as f64 / 1024.0, 2);
    let air_shmem_mib = round_n(air_shmem_kb as f64 / 1024.0, 2);
    let air_linmem_mib = round_n(linmem_steady_kb as f64 / 1024.0, 2);

    let kvm_boot_per_vm_ms = if kvm_n > 0 {
        round_n(1000.0 * kvm_boot_cpu_s / kvm_n as f64, 2)
    } else {
        0.0
    };
    let kvm_steady_per_vm_pct = if kvm_n > 0 {
        round_n(kvm_steady_pct_1c / kvm_n as f64, 4)
    } else {
        0.0
    };
    let kvm_pss_mib = round_n(kvm_pss_kb as f64 / 1024.0, 2);
    let kvm_rss_mib = round_n(kvm_rss_kb as f64 / 1024.0, 2);
    let kvm_ahp_mib = round_n(kvm_ahp_kb as f64 / 1024.0, 2);
    let kvm_per_vm_pss_mib = if kvm_n > 0 {
        round_n(kvm_pss_kb as f64 / 1024.0 / kvm_n as f64, 2)
    } else {
        0.0
    };

    if let Some(parent) = Path::new(&cfg.out_json).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("failed to create '{}': {e}", parent.display()));
        }
    }

    {
        let jf = File::create(&cfg.out_json)
            .unwrap_or_else(|e| panic!("failed to create '{}': {e}", cfg.out_json));
        let mut w = BufWriter::new(jf);
        (|| -> io::Result<()> {
            writeln!(w, "{{")?;
            writeln!(w, "  \"mode\": {},", json_escape(&cfg.mode))?;
            writeln!(w, "  \"native\": true,")?;
            writeln!(w, "  \"kernel_release\": {},", json_escape(&krelease))?;
            writeln!(w, "  \"host_online_cpus\": {host_cpus},")?;
            writeln!(w, "  \"num_vms\": {},", cfg.num_vms)?;
            writeln!(w, "  \"vcpus\": {},", cfg.vcpus)?;
            writeln!(w, "  \"ram\": {},", json_escape(&cfg.ram))?;
            writeln!(w, "  \"batch_size\": {},", cfg.batch_size)?;
            writeln!(w, "  \"sample_secs\": {},", cfg.sample_secs)?;
            writeln!(w, "  \"arbiter\": {{")?;
            writeln!(w, "    \"active\": {arbiter_active},")?;
            writeln!(w, "    \"line\": {}", fmt_opt_str(arbiter_line.as_deref()))?;
            writeln!(w, "  }},")?;
            if dmesg_defects.is_empty() {
                writeln!(w, "  \"kernel_defects\": [],")?;
            } else {
                writeln!(w, "  \"kernel_defects\": [")?;
                for (i, d) in dmesg_defects.iter().enumerate() {
                    let comma = if i + 1 < dmesg_defects.len() { "," } else { "" };
                    writeln!(w, "    {}{comma}", json_escape(d))?;
                }
                writeln!(w, "  ],")?;
            }
            writeln!(w, "  \"timings_s\": {{")?;
            writeln!(
                w,
                "    \"all_vms_boot_and_verify_s\": {},",
                fmt_py_float(round_n(boot_wall_s, 3))
            )?;
            writeln!(
                w,
                "    \"steady_wall_s\": {},",
                fmt_py_float(round_n(steady_wall_s, 3))
            )?;
            writeln!(
                w,
                "    \"shutdown_s\": {}",
                fmt_py_float(round_n(shut_wall_s, 3))
            )?;
            writeln!(w, "  }},")?;
            writeln!(w, "  \"host_cpu\": {{")?;
            writeln!(
                w,
                "    \"boot_busy_s\": {},",
                fmt_py_float(round_n(host_boot_busy_s, 2))
            )?;
            writeln!(
                w,
                "    \"steady_busy_s\": {},",
                fmt_py_float(round_n(host_steady_busy_s, 2))
            )?;
            writeln!(
                w,
                "    \"steady_pct_1core\": {},",
                fmt_py_float(round_n(host_steady_pct_1c, 2))
            )?;
            writeln!(
                w,
                "    \"steady_pct_host\": {}",
                fmt_py_float(round_n(host_steady_pct_1c / host_cpus as f64, 4))
            )?;
            writeln!(w, "  }},")?;
            writeln!(w, "  \"host_memory_mib\": {{")?;
            writeln!(
                w,
                "    \"used_delta\": {},",
                fmt_py_float(round_n(mem_used_delta_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"shmem_delta\": {},",
                fmt_py_float(round_n(shmem_delta_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"anon_delta\": {},",
                fmt_py_float(round_n(anon_delta_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"slab_delta\": {},",
                fmt_py_float(round_n(slab_delta_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"pagetables_delta\": {},",
                fmt_py_float(round_n(pt_delta_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"slab_now\": {},",
                fmt_py_float(round_n(slab_now_kb as f64 / 1024.0, 2))
            )?;
            writeln!(
                w,
                "    \"pagetables_now\": {}",
                fmt_py_float(round_n(pt_now_kb as f64 / 1024.0, 2))
            )?;
            writeln!(w, "  }},")?;

            if airlock_deltas.is_empty() {
                writeln!(w, "  \"airlock_stats\": {{}},")?;
            } else {
                writeln!(w, "  \"airlock_stats\": {{")?;
                for (i, (k, v)) in airlock_deltas.iter().enumerate() {
                    let comma = if i + 1 < airlock_deltas.len() { "," } else { "" };
                    writeln!(w, "    {}: {v}{comma}", json_escape(k))?;
                }
                writeln!(w, "  }},")?;
            }

            let poll_params: Vec<(&str, i64)> = HALT_POLL_PARAM_NAMES
                .iter()
                .filter_map(|&k| airlock_params_after.get(k).map(|&v| (k, v)))
                .collect();
            if poll_params.is_empty() {
                writeln!(w, "  \"airlock_params\": {{}},")?;
            } else {
                writeln!(w, "  \"airlock_params\": {{")?;
                for (i, (k, v)) in poll_params.iter().enumerate() {
                    let comma = if i + 1 < poll_params.len() { "," } else { "" };
                    writeln!(w, "    {}: {v}{comma}", json_escape(k))?;
                }
                writeln!(w, "  }},")?;
            }

            writeln!(w, "  \"split\": {{")?;
            writeln!(w, "    \"airlock\": {{")?;
            writeln!(w, "      \"count\": {air_n},")?;
            writeln!(w, "      \"alive_ok\": {air_alive_ok},")?;
            writeln!(w, "      \"shutdown_ok\": {air_shut_ok},")?;
            write!(w, "      \"boot_ms\": ")?;
            write_summary_stats_json(&mut w, "      ", &air_boot_stats)?;
            writeln!(w, ",")?;
            write!(w, "      \"shutdown_ms\": ")?;
            write_summary_stats_json(&mut w, "      ", &air_shut_stats)?;
            writeln!(w, ",")?;
            writeln!(w, "      \"boot_cpu\": {{")?;
            writeln!(
                w,
                "        \"cpu_s\": {},",
                fmt_py_float(round_n(air_boot_cpu_s, 2))
            )?;
            writeln!(
                w,
                "        \"user_cpu_s\": {},",
                fmt_py_float(round_n(air_user_boot_s, 2))
            )?;
            writeln!(
                w,
                "        \"kthread_cpu_s\": {},",
                fmt_py_float(round_n(air_kthread_boot_s, 2))
            )?;
            writeln!(
                w,
                "        \"per_vm_cpu_ms\": {}",
                fmt_py_float(air_boot_per_vm_ms)
            )?;
            writeln!(w, "      }},")?;
            writeln!(w, "      \"steady_cpu\": {{")?;
            writeln!(w, "        \"ticks\": {air_total_steady_ticks},")?;
            writeln!(w, "        \"user_ticks\": {air_user_steady_ticks},")?;
            writeln!(w, "        \"kthread_ticks\": {air_kthread_steady_ticks},")?;
            writeln!(
                w,
                "        \"cpu_s\": {},",
                fmt_py_float(round_n(air_steady_cpu_s, 2))
            )?;
            writeln!(
                w,
                "        \"pct_1core\": {},",
                fmt_py_float(round_n(air_steady_pct_1c, 2))
            )?;
            writeln!(
                w,
                "        \"per_vm_pct_1core\": {}",
                fmt_py_float(air_steady_per_vm_pct)
            )?;
            writeln!(w, "      }},")?;
            writeln!(w, "      \"memory\": {{")?;
            writeln!(w, "        \"est_total_mib\": {},", fmt_py_float(air_est_total_mib))?;
            writeln!(w, "        \"per_vm_est_mib\": {},", fmt_py_float(air_per_vm_est_mib))?;
            writeln!(w, "        \"user_pss_mib\": {},", fmt_py_float(air_user_pss_mib))?;
            writeln!(w, "        \"user_rss_mib\": {},", fmt_py_float(air_user_rss_mib))?;
            writeln!(
                w,
                "        \"user_anon_huge_mib\": {},",
                fmt_py_float(air_user_ahp_mib)
            )?;
            writeln!(w, "        \"shmem_mib\": {},", fmt_py_float(air_shmem_mib))?;
            writeln!(w, "        \"linmem_mib\": {},", fmt_py_float(air_linmem_mib))?;
            writeln!(w, "        \"user_threads\": {air_user_threads},")?;
            writeln!(
                w,
                "        \"kthreads\": {}",
                if air_n > 0 { air_kthreads_count } else { 0 }
            )?;
            writeln!(w, "      }}")?;
            writeln!(w, "    }},")?;

            writeln!(w, "    \"kvm\": {{")?;
            writeln!(w, "      \"count\": {kvm_n},")?;
            writeln!(w, "      \"alive_ok\": {kvm_alive_ok},")?;
            writeln!(w, "      \"shutdown_ok\": {kvm_shut_ok},")?;
            write!(w, "      \"boot_ms\": ")?;
            write_summary_stats_json(&mut w, "      ", &kvm_boot_stats)?;
            writeln!(w, ",")?;
            write!(w, "      \"shutdown_ms\": ")?;
            write_summary_stats_json(&mut w, "      ", &kvm_shut_stats)?;
            writeln!(w, ",")?;
            writeln!(w, "      \"boot_cpu\": {{")?;
            writeln!(
                w,
                "        \"cpu_s\": {},",
                fmt_py_float(round_n(kvm_boot_cpu_s, 2))
            )?;
            writeln!(
                w,
                "        \"per_vm_cpu_ms\": {}",
                fmt_py_float(kvm_boot_per_vm_ms)
            )?;
            writeln!(w, "      }},")?;
            writeln!(w, "      \"steady_cpu\": {{")?;
            writeln!(w, "        \"ticks\": {kvm_steady_ticks},")?;
            writeln!(
                w,
                "        \"cpu_s\": {},",
                fmt_py_float(round_n(kvm_steady_cpu_s, 2))
            )?;
            writeln!(
                w,
                "        \"pct_1core\": {},",
                fmt_py_float(round_n(kvm_steady_pct_1c, 2))
            )?;
            writeln!(
                w,
                "        \"per_vm_pct_1core\": {}",
                fmt_py_float(kvm_steady_per_vm_pct)
            )?;
            writeln!(w, "      }},")?;
            writeln!(w, "      \"memory\": {{")?;
            writeln!(w, "        \"pss_mib\": {},", fmt_py_float(kvm_pss_mib))?;
            writeln!(w, "        \"rss_mib\": {},", fmt_py_float(kvm_rss_mib))?;
            writeln!(w, "        \"anon_huge_mib\": {},", fmt_py_float(kvm_ahp_mib))?;
            writeln!(
                w,
                "        \"per_vm_pss_mib\": {},",
                fmt_py_float(kvm_per_vm_pss_mib)
            )?;
            writeln!(w, "        \"threads\": {kvm_threads}")?;
            writeln!(w, "      }}")?;
            writeln!(w, "    }}")?;
            writeln!(w, "  }}")?;
            writeln!(w, "}}")?;
            w.flush()
        })()
        .unwrap_or_else(|e| panic!("failed writing '{}': {e}", cfg.out_json));
    }

    println!();
    println!("================================================================================");
    println!(
        "NATIVE SUMMARY: mode={} num_vms={} ({} vCPU, {}) sample={}s",
        cfg.mode, cfg.num_vms, cfg.vcpus, cfg.ram, cfg.sample_secs
    );
    println!("================================================================================");
    println!(
        "Timings (s)     : All_L1_boot+verify={boot_wall_s:.3}s  Shutdown={shut_wall_s:.3}s"
    );
    println!(
        "Host CPU        : boot_busy={host_boot_busy_s:.2}s  steady_busy={host_steady_pct_1c:.2}% (1 core) / {:.4}% of {host_cpus} CPUs",
        host_steady_pct_1c / host_cpus as f64
    );
    println!(
        "Host Mem Delta  : used={:.2} MiB  anon={:.2} MiB  shmem={:.2} MiB  slab={:.2} MiB  pagetables={:.2} MiB",
        mem_used_delta_kb as f64 / 1024.0,
        anon_delta_kb as f64 / 1024.0,
        shmem_delta_kb as f64 / 1024.0,
        slab_delta_kb as f64 / 1024.0,
        pt_delta_kb as f64 / 1024.0,
    );
    if air_n > 0 {
        println!(
            "Airlock ({air_n:3} VM): boot={}/{}/{}ms (mean={}ms)  shut={}/{}ms",
            fmt_py_float(air_boot_stats.median),
            fmt_py_float(air_boot_stats.p95),
            fmt_py_float(air_boot_stats.max),
            fmt_py_float(air_boot_stats.mean),
            fmt_py_float(air_shut_stats.median),
            fmt_py_float(air_shut_stats.max),
        );
        println!(
            "  Airlock CPU   : boot={air_boot_cpu_s:.2}s (u={air_user_boot_s:.2}s, k={air_kthread_boot_s:.2}s, {air_boot_per_vm_ms:.1}ms/VM)  steady={air_steady_pct_1c:.2}% 1c ({air_steady_per_vm_pct:.4}%/VM; ticks={air_total_steady_ticks})"
        );
        println!(
            "  Airlock Mem   : {air_est_total_mib:.2} MiB ({air_per_vm_est_mib:.2} MiB/VM = pss {air_user_pss_mib:.2} + shmem {air_shmem_mib:.2} + linmem {air_linmem_mib:.2})  thr={air_user_threads}+{air_kthreads_count}"
        );
        println!("  Airlock Stats : {airlock_deltas:?}");
    }
    if kvm_n > 0 {
        println!(
            "KVM     ({kvm_n:3} VM): boot={}/{}/{}ms (mean={}ms)  shut={}/{}ms",
            fmt_py_float(kvm_boot_stats.median),
            fmt_py_float(kvm_boot_stats.p95),
            fmt_py_float(kvm_boot_stats.max),
            fmt_py_float(kvm_boot_stats.mean),
            fmt_py_float(kvm_shut_stats.median),
            fmt_py_float(kvm_shut_stats.max),
        );
        println!(
            "  KVM CPU       : boot={kvm_boot_cpu_s:.2}s ({kvm_boot_per_vm_ms:.1}ms/VM)  steady={kvm_steady_pct_1c:.2}% 1c ({kvm_steady_per_vm_pct:.4}%/VM; ticks={kvm_steady_ticks})"
        );
        println!(
            "  KVM Mem       : pss={kvm_pss_mib:.2} MiB ({kvm_per_vm_pss_mib:.2} MiB/VM, rss={kvm_rss_mib:.2}, anon_huge={kvm_ahp_mib:.2})  thr={kvm_threads}"
        );
    }
    println!("Kernel defects  : {}", dmesg_defects.len());
    println!("Results JSON    : {}", cfg.out_json);
    let _ = io::stdout().flush();

    if !dmesg_defects.is_empty() {
        for ln in dmesg_defects.iter().take(10) {
            eprintln!("  DEFECT: {ln}");
        }
        std::process::exit(1);
    }
    if air_n > 0 && linmem_after_cleanup_kib != 0 {
        panic!("Airlock linmem_committed_kib non-zero after cleanup: {linmem_after_cleanup_kib}");
    }
    if let Some(bad) = vms.iter().find(|v| v.exit_code != Some(0)) {
        panic!(
            "Non-zero VM shutdown exit code: vm={} kind={} rc={:?}",
            bad.idx,
            kind_name(bad.kind),
            bad.exit_code
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_native_args_and_kind() {
        let raw: Vec<String> = vec![
            "--mode=airlock",
            "--num-vms",
            "16",
            "--vcpus",
            "2",
            "--ram",
            "256M",
            "--batch-size",
            "8",
            "--sample-secs",
            "15",
            "--boot-timeout",
            "90",
            "--guest-kernel",
            "/tmp/bzImage",
            "--guest-initrd",
            "/tmp/initrd",
            "--vmm-io-bin",
            "/tmp/vmm-io",
            "--out-json",
            "/tmp/out.json",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let parsed = parse_native_args(&raw);
        assert_eq!(parsed.mode, "airlock");
        assert_eq!(parsed.num_vms, 16);
        assert_eq!(parsed.boot_timeout_secs, 90);
        assert!(vm_kind_for_idx("mixed", 1) == VmKind::Airlock);
        assert!(vm_kind_for_idx("mixed", 2) == VmKind::Kvm);
    }

    #[test]
    fn test_proc_stat_and_dmesg_filtering() {
        let cpu = "cpu  100 0 200 1000 50 10 20 0 0 0\ncpu0 50 0 100 500 25 5 10 0\n";
        assert_eq!(parse_proc_stat_cpu_str(cpu), (330, 1380));

        let st = "1234 (airlock-vcpu/0) S 2 0 0 0 -1 69238848 0 0 0 0 15 27 0 0 20 0 1 0 100 0 0\n";
        let (comm, ticks, thr) = parse_pid_stat_str(st).unwrap();
        assert_eq!(comm, "airlock-vcpu/0");
        assert_eq!(ticks, 42);
        assert_eq!(thr, 1);

        let dmesg = "[   9.500000] WARNING: old boot warning\n[  12.100000] ok\n[  15.250000] BUG: test oops\n";
        let recent = filter_dmesg_since(dmesg, 11.0);
        assert_eq!(recent.len(), 2);
        assert!(recent.iter().any(|l| BAD_DMESG_PATTERNS.iter().any(|p| l.contains(p))));
    }

    #[test]
    fn test_summarize_ms_percentiles() {
        let stats = summarize_ms(&[100.0, 200.0, 300.0, 400.0]);
        assert_eq!(stats.count, 4);
        assert_eq!(stats.median, 250.0);
        assert_eq!(stats.p95, 400.0);
        assert_eq!(stats.max, 400.0);
        assert_eq!(stats.mean, 250.0);

        let twenty: Vec<f64> = (1..=20).map(|v| v as f64).collect();
        let s20 = summarize_ms(&twenty);
        assert_eq!(s20.p95, 19.0);
    }
}
