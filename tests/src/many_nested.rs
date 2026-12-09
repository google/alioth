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

//! Native Rust L0 harness for `vm_scripts/run-many-nested-vms.sh`.
//!
//! Replaces the inline `python3` PTY + `/proc` sampler + JSON reporter so
//! benchmarks run identically on minimal hosts without Python (e.g. minimal initramfs hosts).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

const PROGRESS_PREFIXES: &[&str] = &[
    "L1_ARBITER ",
    "L1_READY ",
    "WAVE_READY ",
    "L1_BOOT_CPU ",
    "L1_SPLIT_BOOT ",
    "L1_MEMINFO ",
    "L1_AIRLOCK_STATS ",
    "L1_SPLIT_STEADY ",
    "L1_SPLIT_MEM ",
    "L1_SPLIT_SHUTDOWN ",
    "L1_AIRLOCK_CLEANUP ",
    "MANY_VMS_ALL_ALIVE ",
    "MANY_VMS_CLEAN_SHUTDOWN ",
    "L1_ABORT ",
    "L1_ERROR ",
    "L2_EARLY_EXIT ",
    "L2_BOOT_TIMEOUT ",
    "L2_LIVENESS_FAILED ",
    "L2_SHUTDOWN_TIMEOUT ",
    "L2_BAD_EXIT ",
    "Kernel panic",
];

type KvPairs = Vec<(String, String)>;

#[derive(Default)]
struct Markers {
    l1_arbiter: Option<String>,
    l1_ready: Option<String>,
    l1_boot_cpu: Option<String>,
    l1_split_boot: BTreeMap<String, KvPairs>,
    l1_meminfo: Option<String>,
    l1_airlock_stats: Option<String>,
    all_alive: Option<String>,
    l1_split_steady: Option<String>,
    l1_split_mem: Option<String>,
    l1_split_shutdown: BTreeMap<String, KvPairs>,
    clean_shutdown: Option<String>,
}

#[derive(Clone, Copy)]
struct ProcSample {
    vm_rss_kib: u64,
    vm_hwm_kib: u64,
    rss_anon_kib: u64,
    rss_file_kib: u64,
    rss_shmem_kib: u64,
    pss_kib: u64,
    anon_huge_pages_kib: u64,
    private_dirty_kib: u64,
    threads: u64,
}

impl ProcSample {
    fn field(&self, name: &str) -> u64 {
        match name {
            "VmRSS" => self.vm_rss_kib,
            "VmHWM" => self.vm_hwm_kib,
            "RssAnon" => self.rss_anon_kib,
            "RssFile" => self.rss_file_kib,
            "RssShmem" => self.rss_shmem_kib,
            "Pss" => self.pss_kib,
            "AnonHugePages" => self.anon_huge_pages_kib,
            "Private_Dirty" => self.private_dirty_kib,
            _ => 0,
        }
    }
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
        child.wait().expect("failed to wait on outer cloud-hypervisor")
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

pub fn parse_online_cpus_str(raw: &str) -> u64 {
    let mut total = 0u64;
    for part in raw.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                if end >= start {
                    total += end - start + 1;
                }
            }
        } else if part.parse::<u64>().is_ok() {
            total += 1;
        }
    }
    total
}

pub(crate) fn count_online_cpus() -> u64 {
    if let Ok(raw) = fs::read_to_string("/sys/devices/system/cpu/online") {
        let count = parse_online_cpus_str(&raw);
        if count > 0 {
            return count;
        }
    }
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as u64 } else { 1 }
}

fn read_proc_cpu_seconds(pid: u32, clk_tck: f64) -> f64 {
    let path = format!("/proc/{pid}/stat");
    let data = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read '{path}': {e}"));
    let rparen = data
        .rfind(')')
        .unwrap_or_else(|| panic!("malformed /proc stat in '{path}'"));
    let rest = data.get(rparen + 2..).unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields
        .get(11)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing utime in '{path}'"));
    let stime: u64 = fields
        .get(12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing stime in '{path}'"));
    (utime + stime) as f64 / clk_tck
}

pub fn parse_kb_fields_from_str(contents: &str, wanted: &[&str]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in contents.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if !wanted.contains(&key) {
            continue;
        }
        let num = val
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        out.insert(key.to_string(), num);
    }
    out
}

pub(crate) fn parse_kb_fields(path: &str, wanted: &[&str]) -> BTreeMap<String, u64> {
    let contents = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read '{path}': {e}"));
    parse_kb_fields_from_str(&contents, wanted)
}

pub(crate) fn read_smaps_rollup_kb(pid: u32) -> (u64, u64, u64) {
    let Ok(contents) = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) else {
        return (0, 0, 0);
    };
    let map = parse_kb_fields_from_str(&contents, &["Pss", "Rss", "AnonHugePages"]);
    (
        map.get("Pss").copied().unwrap_or(0),
        map.get("Rss").copied().unwrap_or(0),
        map.get("AnonHugePages").copied().unwrap_or(0),
    )
}

fn take_proc_sample(pid: u32) -> ProcSample {
    let st = parse_kb_fields(
        &format!("/proc/{pid}/status"),
        &["VmRSS", "VmHWM", "RssAnon", "RssFile", "RssShmem", "Threads"],
    );
    let sm = parse_kb_fields(
        &format!("/proc/{pid}/smaps_rollup"),
        &["Pss", "AnonHugePages", "Private_Dirty"],
    );
    let get = |k: &str| -> u64 { st.get(k).copied().or_else(|| sm.get(k).copied()).unwrap_or(0) };
    ProcSample {
        vm_rss_kib: get("VmRSS"),
        vm_hwm_kib: get("VmHWM"),
        rss_anon_kib: get("RssAnon"),
        rss_file_kib: get("RssFile"),
        rss_shmem_kib: get("RssShmem"),
        pss_kib: get("Pss"),
        anon_huge_pages_kib: get("AnonHugePages"),
        private_dirty_kib: get("Private_Dirty"),
        threads: get("Threads"),
    }
}

/// Parses `key=value` and `key="quoted value"` tokens identically to the Python regex:
/// `([A-Za-z0-9_]+)=(?:"([^"]*)"|(\S+))`.
pub fn parse_kv(text: &str) -> KvPairs {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < len {
        let start = i;
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i > start && i < len && bytes[i] == b'=' {
            let key = &text[start..i];
            i += 1;
            if i < len {
                if bytes[i] == b'"' {
                    i += 1;
                    let vstart = i;
                    while i < len && bytes[i] != b'"' {
                        i += 1;
                    }
                    if i < len {
                        out.push((key.to_string(), text[vstart..i].to_string()));
                        i += 1;
                        continue;
                    }
                    // Unterminated quote: rewind to '=' + 1 and retry as unquoted if non-whitespace.
                    i = vstart - 1;
                }
                let vstart = i;
                while i < len && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i > vstart {
                    out.push((key.to_string(), text[vstart..i].to_string()));
                    continue;
                }
            }
        }
        if i == start {
            i += 1;
        }
    }
    out
}

fn kv_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn kv_int(kv: &[(String, String)], key: &str, default: i64) -> i64 {
    match kv_get(kv, key) {
        Some(raw) => {
            if let Ok(v) = raw.parse::<i64>() {
                v
            } else if let Ok(f) = raw.parse::<f64>() {
                f.trunc() as i64
            } else {
                default
            }
        }
        None => default,
    }
}

pub(crate) fn round_n(val: f64, decimals: i32) -> f64 {
    let factor = 10f64.powi(decimals);
    let r = (val * factor).round() / factor;
    if r == 0.0 { 0.0 } else { r }
}

fn kv_float(kv: &[(String, String)], key: &str, default: f64) -> f64 {
    match kv_get(kv, key) {
        Some(raw) => raw.parse::<f64>().map(|v| round_n(v, 3)).unwrap_or(default),
        None => default,
    }
}

pub(crate) fn median_u64(vals: &[u64]) -> f64 {
    assert!(!vals.is_empty(), "median of empty sample list");
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2] as f64
    } else {
        (sorted[n / 2 - 1] as f64 + sorted[n / 2] as f64) / 2.0
    }
}

struct HarnessState {
    markers: Markers,
    sample_started: bool,
    t_launch: Instant,
    t_l1_ready: Option<Instant>,
    t_all_alive: Option<Instant>,
    l1_boot_s: Option<f64>,
    all_vms_boot_and_verify_s: Option<f64>,
    cpu_cum_until_alive_s: Option<f64>,
    pty_eof: bool,
    line_buf: Vec<u8>,
    child_pid: u32,
    clk_tck: f64,
}

impl HarnessState {
    fn handle_line(&mut self, raw_line: &[u8]) {
        let lossy = String::from_utf8_lossy(raw_line);
        let text = lossy.trim_end_matches(&['\r', '\n'][..]);
        if text.is_empty() {
            return;
        }
        if PROGRESS_PREFIXES.iter().any(|p| text.starts_with(p)) {
            println!("[L1] {text}");
            let _ = io::stdout().flush();
        }
        if text.starts_with("L1_ARBITER ") {
            self.markers.l1_arbiter = Some(text.to_string());
        } else if text.starts_with("L1_READY ") && self.t_l1_ready.is_none() {
            let now = Instant::now();
            self.t_l1_ready = Some(now);
            self.l1_boot_s = Some(now.duration_since(self.t_launch).as_secs_f64());
            self.markers.l1_ready = Some(text.to_string());
        } else if text.starts_with("L1_BOOT_CPU ") {
            self.markers.l1_boot_cpu = Some(text.to_string());
        } else if text.starts_with("L1_SPLIT_BOOT ") {
            let kv = parse_kv(text);
            if let Some(kind) = kv_get(&kv, "kind") {
                self.markers.l1_split_boot.insert(kind.to_string(), kv);
            }
        } else if text.starts_with("L1_MEMINFO ") {
            self.markers.l1_meminfo = Some(text.to_string());
        } else if text.starts_with("L1_AIRLOCK_STATS ") {
            self.markers.l1_airlock_stats = Some(text.to_string());
        } else if text.starts_with("MANY_VMS_ALL_ALIVE ") && self.t_all_alive.is_none() {
            let now = Instant::now();
            self.t_all_alive = Some(now);
            self.cpu_cum_until_alive_s = Some(read_proc_cpu_seconds(self.child_pid, self.clk_tck));
            if let Some(t_ready) = self.t_l1_ready {
                self.all_vms_boot_and_verify_s =
                    Some(now.duration_since(t_ready).as_secs_f64());
            }
            self.markers.all_alive = Some(text.to_string());
        } else if text == "L1_SAMPLE_STARTED" {
            self.sample_started = true;
        } else if text.starts_with("L1_SPLIT_STEADY ") {
            self.markers.l1_split_steady = Some(text.to_string());
        } else if text.starts_with("L1_SPLIT_MEM ") {
            self.markers.l1_split_mem = Some(text.to_string());
        } else if text.starts_with("L1_SPLIT_SHUTDOWN ") {
            let kv = parse_kv(text);
            if let Some(kind) = kv_get(&kv, "kind") {
                self.markers.l1_split_shutdown.insert(kind.to_string(), kv);
            }
        } else if text.starts_with("MANY_VMS_CLEAN_SHUTDOWN ") {
            self.markers.clean_shutdown = Some(text.to_string());
        }
    }

    fn pump_once(
        &mut self,
        master_fd: RawFd,
        log_file: &mut File,
        timeout: Duration,
    ) {
        if self.pty_eof {
            std::thread::sleep(timeout.min(Duration::from_millis(50)));
            return;
        }
        let timeout_ms = (timeout.as_secs_f64() * 1000.0).ceil().clamp(0.0, i32::MAX as f64) as libc::c_int;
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
        let chunk = &buf[..n as usize];
        let _ = log_file.write_all(chunk);
        let _ = log_file.flush();
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.line_buf.drain(..=pos).collect();
            self.handle_line(&line[..line.len() - 1]);
        }
    }

    fn drain_for(&mut self, master_fd: RawFd, log_file: &mut File, duration: Duration) {
        let deadline = Instant::now() + duration;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem = deadline - now;
            self.pump_once(master_fd, log_file, rem.min(Duration::from_millis(100)));
        }
    }

    fn wait_until<F>(
        &mut self,
        child: &mut ChildKillGuard,
        master_fd: RawFd,
        log_file: &mut File,
        serial_log_path: &str,
        pred: F,
        timeout: Duration,
        desc: &str,
    ) where
        F: Fn(&Self) -> bool,
    {
        let deadline = Instant::now() + timeout;
        while !pred(self) {
            if let Ok(Some(status)) = child.as_mut().try_wait() {
                self.drain_for(master_fd, log_file, Duration::from_millis(300));
                if !self.line_buf.is_empty() {
                    let rem = std::mem::take(&mut self.line_buf);
                    self.handle_line(&rem);
                }
                panic!(
                    "outer cloud-hypervisor exited unexpectedly (rc={}) before {desc}; see {serial_log_path}",
                    status.code().unwrap_or(-1)
                );
            }
            if Instant::now() > deadline {
                panic!("timed out waiting for {desc}; see {serial_log_path}");
            }
            self.pump_once(master_fd, log_file, Duration::from_millis(100));
        }
    }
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
            panic!("failed writing command to outer PTY master: {err}");
        }
    }
}

pub(crate) fn open_pty_with(raw: bool, nonblock: bool) -> (File, RawFd) {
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
        io::Error::last_os_error()
    );
    unsafe {
        let _ = libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        if nonblock {
            let flags = libc::fcntl(master_fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave_fd, &mut tio) == 0 {
            if raw {
                libc::cfmakeraw(&mut tio);
            } else {
                tio.c_lflag &= !(libc::ECHO | libc::ICANON);
            }
            let _ = libc::tcsetattr(slave_fd, libc::TCSANOW, &tio);
        }
    }
    let master = unsafe { File::from_raw_fd(master_fd) };
    (master, slave_fd)
}

fn open_noecho_pty() -> (File, RawFd) {
    open_pty_with(false, false)
}

fn parse_clean_shutdown(line: &str) -> Option<(u64, u64)> {
    let kv = parse_kv(line);
    let ok = kv_get(&kv, "ok")?.parse::<u64>().ok()?;
    let total = kv_get(&kv, "total")?.parse::<u64>().ok()?;
    Some((ok, total))
}

struct CpuBlock {
    wall_ms: i64,
    ticks: i64,
    cpu_s: f64,
    equiv_cores: f64,
    pct_1core: f64,
    per_vm_cpu_ms: f64,
    per_vm_pct_1core: f64,
    user_ticks: Option<i64>,
    user_cpu_s: Option<f64>,
    kthread_ticks: Option<i64>,
    kthread_cpu_s: Option<f64>,
}

fn build_cpu_block(
    wall_ms: i64,
    ticks: i64,
    count: u64,
    user_ticks: Option<i64>,
    kthread_ticks: Option<i64>,
) -> CpuBlock {
    let wall_s = (wall_ms as f64 / 1000.0).max(1e-6);
    let cpu_s = ticks as f64 / 100.0;
    let equiv = cpu_s / wall_s;
    let pct_1core = equiv * 100.0;
    CpuBlock {
        wall_ms,
        ticks,
        cpu_s: round_n(cpu_s, 3),
        equiv_cores: round_n(equiv, 4),
        pct_1core: round_n(pct_1core, 2),
        per_vm_cpu_ms: if count > 0 {
            round_n((cpu_s * 1000.0) / count as f64, 2)
        } else {
            0.0
        },
        per_vm_pct_1core: if count > 0 {
            round_n(pct_1core / count as f64, 3)
        } else {
            0.0
        },
        user_ticks,
        user_cpu_s: user_ticks.map(|ut| round_n(ut as f64 / 100.0, 3)),
        kthread_ticks,
        kthread_cpu_s: kthread_ticks.map(|kt| round_n(kt as f64 / 100.0, 3)),
    }
}

struct TimingBoot {
    count: i64,
    alive_ok: i64,
    median: f64,
    p95: f64,
    max: f64,
    mean: f64,
    alive_median: f64,
    alive_max: f64,
    wall: f64,
}

fn build_timing_boot(map: &BTreeMap<String, KvPairs>, kind: &str) -> TimingBoot {
    let empty = Vec::new();
    let bk = map.get(kind).unwrap_or(&empty);
    TimingBoot {
        count: kv_int(bk, "count", 0),
        alive_ok: kv_int(bk, "ok", 0),
        median: kv_float(bk, "boot_med_ms", 0.0),
        p95: kv_float(bk, "boot_p95_ms", 0.0),
        max: kv_float(bk, "boot_max_ms", 0.0),
        mean: kv_float(bk, "boot_mean_ms", 0.0),
        alive_median: kv_float(bk, "alive_med_ms", 0.0),
        alive_max: kv_float(bk, "alive_max_ms", 0.0),
        wall: kv_float(bk, "wall_ms", 0.0),
    }
}

struct TimingShut {
    total: i64,
    shutdown_ok: i64,
    median: f64,
    p95: f64,
    max: f64,
    mean: f64,
    wall: f64,
}

fn build_timing_shut(map: &BTreeMap<String, KvPairs>, kind: &str) -> TimingShut {
    let empty = Vec::new();
    let sk = map.get(kind).unwrap_or(&empty);
    TimingShut {
        total: kv_int(sk, "total", 0),
        shutdown_ok: kv_int(sk, "ok", 0),
        median: kv_float(sk, "shut_med_ms", 0.0),
        p95: kv_float(sk, "shut_p95_ms", 0.0),
        max: kv_float(sk, "shut_max_ms", 0.0),
        mean: kv_float(sk, "shut_mean_ms", 0.0),
        wall: kv_float(sk, "wall_ms", 0.0),
    }
}

struct MemStat {
    median_mib: f64,
    median_gib: f64,
    max_mib: f64,
    max_gib: f64,
    median_per_l2_vm_mib: f64,
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn fmt_py_float(v: f64) -> String {
    let clean = if v == 0.0 { 0.0 } else { v };
    if clean.fract() == 0.0 {
        format!("{clean:.1}")
    } else {
        format!("{clean}")
    }
}

pub(crate) fn fmt_opt_str(s: Option<&str>) -> String {
    match s {
        Some(v) => json_escape(v),
        None => "null".to_string(),
    }
}

fn fmt_opt_float(v: Option<f64>) -> String {
    match v {
        Some(x) => fmt_py_float(x),
        None => "null".to_string(),
    }
}

fn write_cpu_block_json<W: Write>(
    w: &mut W,
    indent: &str,
    b: &CpuBlock,
) -> io::Result<()> {
    let inner = format!("{indent}  ");
    writeln!(w, "{{")?;
    writeln!(w, "{inner}\"wall_ms\": {},", b.wall_ms)?;
    writeln!(w, "{inner}\"ticks\": {},", b.ticks)?;
    writeln!(w, "{inner}\"cpu_s\": {},", fmt_py_float(b.cpu_s))?;
    writeln!(w, "{inner}\"equiv_cores\": {},", fmt_py_float(b.equiv_cores))?;
    writeln!(w, "{inner}\"pct_1core\": {},", fmt_py_float(b.pct_1core))?;
    writeln!(
        w,
        "{inner}\"per_vm_cpu_ms\": {},",
        fmt_py_float(b.per_vm_cpu_ms)
    )?;
    if b.user_ticks.is_some() || b.kthread_ticks.is_some() {
        writeln!(
            w,
            "{inner}\"per_vm_pct_1core\": {},",
            fmt_py_float(b.per_vm_pct_1core)
        )?;
        if let (Some(ut), Some(ucs)) = (b.user_ticks, b.user_cpu_s) {
            writeln!(w, "{inner}\"user_ticks\": {ut},")?;
            if b.kthread_ticks.is_some() {
                writeln!(w, "{inner}\"user_cpu_s\": {},", fmt_py_float(ucs))?;
            } else {
                writeln!(w, "{inner}\"user_cpu_s\": {}", fmt_py_float(ucs))?;
            }
        }
        if let (Some(kt), Some(kcs)) = (b.kthread_ticks, b.kthread_cpu_s) {
            writeln!(w, "{inner}\"kthread_ticks\": {kt},")?;
            writeln!(w, "{inner}\"kthread_cpu_s\": {}", fmt_py_float(kcs))?;
        }
    } else {
        writeln!(
            w,
            "{inner}\"per_vm_pct_1core\": {}",
            fmt_py_float(b.per_vm_pct_1core)
        )?;
    }
    write!(w, "{indent}}}")
}

fn write_timing_boot_json<W: Write>(
    w: &mut W,
    indent: &str,
    b: &TimingBoot,
) -> io::Result<()> {
    let inner = format!("{indent}  ");
    writeln!(w, "{{")?;
    writeln!(w, "{inner}\"count\": {},", b.count)?;
    writeln!(w, "{inner}\"alive_ok\": {},", b.alive_ok)?;
    writeln!(w, "{inner}\"median\": {},", fmt_py_float(b.median))?;
    writeln!(w, "{inner}\"p95\": {},", fmt_py_float(b.p95))?;
    writeln!(w, "{inner}\"max\": {},", fmt_py_float(b.max))?;
    writeln!(w, "{inner}\"mean\": {},", fmt_py_float(b.mean))?;
    writeln!(w, "{inner}\"alive_median\": {},", fmt_py_float(b.alive_median))?;
    writeln!(w, "{inner}\"alive_max\": {},", fmt_py_float(b.alive_max))?;
    writeln!(w, "{inner}\"wall\": {}", fmt_py_float(b.wall))?;
    write!(w, "{indent}}}")
}

fn write_timing_shut_json<W: Write>(
    w: &mut W,
    indent: &str,
    s: &TimingShut,
) -> io::Result<()> {
    let inner = format!("{indent}  ");
    writeln!(w, "{{")?;
    writeln!(w, "{inner}\"total\": {},", s.total)?;
    writeln!(w, "{inner}\"shutdown_ok\": {},", s.shutdown_ok)?;
    writeln!(w, "{inner}\"median\": {},", fmt_py_float(s.median))?;
    writeln!(w, "{inner}\"p95\": {},", fmt_py_float(s.p95))?;
    writeln!(w, "{inner}\"max\": {},", fmt_py_float(s.max))?;
    writeln!(w, "{inner}\"mean\": {},", fmt_py_float(s.mean))?;
    writeln!(w, "{inner}\"wall\": {}", fmt_py_float(s.wall))?;
    write!(w, "{indent}}}")
}

fn write_split_kv_map_json<W: Write>(
    w: &mut W,
    indent: &str,
    map: &BTreeMap<String, KvPairs>,
) -> io::Result<()> {
    if map.is_empty() {
        return write!(w, "{{}}");
    }
    let inner = format!("{indent}  ");
    let kv_indent = format!("{inner}  ");
    writeln!(w, "{{")?;
    for (idx, (kind, pairs)) in map.iter().enumerate() {
        write!(w, "{inner}{}: ", json_escape(kind))?;
        if pairs.is_empty() {
            write!(w, "{{}}")?;
        } else {
            writeln!(w, "{{")?;
            for (kidx, (k, v)) in pairs.iter().enumerate() {
                let comma = if kidx + 1 < pairs.len() { "," } else { "" };
                writeln!(w, "{kv_indent}{}: {}{}", json_escape(k), json_escape(v), comma)?;
            }
            write!(w, "{inner}}}")?;
        }
        if idx + 1 < map.len() {
            writeln!(w, ",")?;
        } else {
            writeln!(w)?;
        }
    }
    write!(w, "{indent}}}")
}

pub fn run_many_nested(args: &[String]) {
    assert_eq!(
        args.len(),
        13,
        "Usage: stage_airlock_guest run-many-nested <chv_bin> <outer_vcpus> <outer_ram> <l1_kernel> <l1_initrd> <mode> <num_vms> <l2_vcpus> <l2_ram> <batch_size> <sample_secs> <serial_log> <results_json>"
    );
    let chv_bin = &args[0];
    let outer_vcpus: u64 = args[1].parse().expect("invalid outer_vcpus");
    let outer_ram = &args[2];
    let l1_kernel = &args[3];
    let l1_initrd = &args[4];
    let mode = &args[5];
    let num_vms: u64 = args[6].parse().expect("invalid num_vms");
    let l2_vcpus: u64 = args[7].parse().expect("invalid l2_vcpus");
    let l2_ram = &args[8];
    let batch_size: u64 = args[9].parse().expect("invalid batch_size");
    let sample_secs: u64 = args[10].parse().expect("invalid sample_secs");
    let serial_log_path = &args[11];
    let results_json_path = &args[12];

    let raw_clk = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let clk_tck = if raw_clk > 0 { raw_clk as f64 } else { 100.0 };
    let host_online_cpus = count_online_cpus();

    let (master_file, slave_fd) = open_noecho_pty();
    let master_fd = master_file.as_raw_fd();

    let slave_dup1 = unsafe { libc::dup(slave_fd) };
    let slave_dup2 = unsafe { libc::dup(slave_fd) };
    assert!(slave_dup1 >= 0 && slave_dup2 >= 0, "dup(slave_fd) failed");
    let slave_in = unsafe { File::from_raw_fd(slave_fd) };
    let slave_out = unsafe { File::from_raw_fd(slave_dup1) };
    let slave_err = unsafe { File::from_raw_fd(slave_dup2) };

    let mut cmd = Command::new(chv_bin);
    cmd.args([
        "--cpus",
        &format!("boot={outer_vcpus},nested=on"),
        "--memory",
        &format!("size={outer_ram},thp=on"),
        "--console",
        "off",
        "--serial",
        "tty",
        "--kernel",
        l1_kernel,
        "--initramfs",
        l1_initrd,
        "--cmdline",
        "console=ttyS0 rdinit=/init",
    ])
    .stdin(Stdio::from(slave_in))
    .stdout(Stdio::from(slave_out))
    .stderr(Stdio::from(slave_err));

    let t_launch = Instant::now();
    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn '{chv_bin}': {e}"));
    let child_pid = child.id();
    let mut child_guard = ChildKillGuard::new(child);

    let mut log_file = File::create(serial_log_path)
        .unwrap_or_else(|e| panic!("failed to create serial log '{serial_log_path}': {e}"));

    let mut st = HarnessState {
        markers: Markers::default(),
        sample_started: false,
        t_launch,
        t_l1_ready: None,
        t_all_alive: None,
        l1_boot_s: None,
        all_vms_boot_and_verify_s: None,
        cpu_cum_until_alive_s: None,
        pty_eof: false,
        line_buf: Vec::new(),
        child_pid,
        clk_tck,
    };

    st.wait_until(
        &mut child_guard,
        master_fd,
        &mut log_file,
        serial_log_path,
        |s| s.markers.all_alive.is_some(),
        Duration::from_secs(660),
        "MANY_VMS_ALL_ALIVE",
    );

    st.drain_for(master_fd, &mut log_file, Duration::from_secs(2));
    write_master_all(master_fd, b"SAMPLE_START\n");
    st.wait_until(
        &mut child_guard,
        master_fd,
        &mut log_file,
        serial_log_path,
        |s| s.sample_started,
        Duration::from_secs(30),
        "L1_SAMPLE_STARTED",
    );

    let c0 = read_proc_cpu_seconds(child_pid, clk_tck);
    let t0 = Instant::now();
    let mut samples = Vec::with_capacity(sample_secs as usize);
    for idx in 0..sample_secs {
        let target = t0 + Duration::from_secs(idx + 1);
        let now = Instant::now();
        if target > now {
            st.drain_for(master_fd, &mut log_file, target - now);
        }
        samples.push(take_proc_sample(child_pid));
    }
    let c1 = read_proc_cpu_seconds(child_pid, clk_tck);
    let t1 = Instant::now();

    write_master_all(master_fd, b"SAMPLE_END\n");
    st.wait_until(
        &mut child_guard,
        master_fd,
        &mut log_file,
        serial_log_path,
        |s| s.markers.l1_split_steady.is_some() && s.markers.l1_split_mem.is_some(),
        Duration::from_secs(60),
        "L1_SPLIT_STEADY/L1_SPLIT_MEM",
    );

    let steady_wall_s = (t1.duration_since(t0).as_secs_f64()).max(1e-6);
    let steady_cpu_delta_s = c1 - c0;
    let steady_equiv_cores = steady_cpu_delta_s / steady_wall_s;
    let steady_cpu_pct_1core = steady_equiv_cores * 100.0;
    let steady_cpu_pct_host = (steady_equiv_cores / host_online_cpus as f64) * 100.0;

    let t_shut_req = Instant::now();
    write_master_all(master_fd, b"SHUTDOWN_ALL\n");

    let shut_deadline = t_shut_req + Duration::from_secs(180);
    while child_guard.as_mut().try_wait().ok().flatten().is_none() {
        if Instant::now() > shut_deadline {
            panic!("timed out waiting for outer cloud-hypervisor shutdown; see {serial_log_path}");
        }
        st.pump_once(master_fd, &mut log_file, Duration::from_millis(100));
    }

    st.drain_for(master_fd, &mut log_file, Duration::from_millis(200));
    if !st.line_buf.is_empty() {
        let rem = std::mem::take(&mut st.line_buf);
        st.handle_line(&rem);
    }

    let status = child_guard.wait_done();
    let t_exit = Instant::now();
    let shutdown_s = t_exit.duration_since(t_shut_req).as_secs_f64();
    let rc = status.code().unwrap_or(-1);
    assert_eq!(
        rc, 0,
        "outer cloud-hypervisor exited with rc={rc}; see {serial_log_path}"
    );

    let clean_line = st.markers.clean_shutdown.as_deref().unwrap_or_else(|| {
        panic!("missing MANY_VMS_CLEAN_SHUTDOWN marker; see {serial_log_path}")
    });
    let Some((shut_ok, shut_total)) = parse_clean_shutdown(clean_line) else {
        panic!("incomplete shutdown ({clean_line}); see {serial_log_path}");
    };
    assert!(
        shut_ok == num_vms && shut_total == num_vms,
        "incomplete shutdown ({clean_line}); see {serial_log_path}"
    );

    let arb_kv = st
        .markers
        .l1_arbiter
        .as_deref()
        .map(parse_kv)
        .unwrap_or_default();
    let arbiter_active = kv_get(&arb_kv, "active") == Some("1");
    let arbiter_line = kv_get(&arb_kv, "line").map(|s| s.to_string());
    if mode == "mixed" && !arbiter_active {
        panic!(
            "x86/virt arbiter was not active in mixed mode ({:?}); see {serial_log_path}",
            st.markers.l1_arbiter
        );
    }

    let boot_cpu_kv = st
        .markers
        .l1_boot_cpu
        .as_deref()
        .map(parse_kv)
        .unwrap_or_default();
    let steady_kv = st
        .markers
        .l1_split_steady
        .as_deref()
        .map(parse_kv)
        .unwrap_or_default();
    let mem_kv = st
        .markers
        .l1_split_mem
        .as_deref()
        .map(parse_kv)
        .unwrap_or_default();

    let air_b = build_timing_boot(&st.markers.l1_split_boot, "airlock");
    let air_s = build_timing_shut(&st.markers.l1_split_shutdown, "airlock");
    let air_cnt = air_b.count.max(0) as u64;
    let air_boot_wall_ms = kv_int(&boot_cpu_kv, "wall_ms", 1);
    let air_steady_wall_ms = kv_int(&steady_kv, "wall_ms", 1);
    let air_u_pss_kb = kv_int(&mem_kv, "airlock_user_pss_kb", 0);
    let air_u_rss_kb = kv_int(&mem_kv, "airlock_user_rss_kb", 0);
    let air_u_ahp_kb = kv_int(&mem_kv, "airlock_user_anon_huge_kb", 0);
    let air_shm_kb = kv_int(&mem_kv, "airlock_shmem_kb", 0);
    let air_lmem_kb = kv_int(&mem_kv, "linmem_kb", 0);
    let air_est_kb = kv_int(&mem_kv, "airlock_est_mem_kb", 0);

    let air_boot_cpu = build_cpu_block(
        air_boot_wall_ms,
        kv_int(&boot_cpu_kv, "airlock_ticks", 0),
        air_cnt,
        Some(kv_int(&boot_cpu_kv, "airlock_user_ticks", 0)),
        Some(kv_int(&boot_cpu_kv, "airlock_kthread_ticks", 0)),
    );
    let air_steady_cpu = build_cpu_block(
        air_steady_wall_ms,
        kv_int(&steady_kv, "airlock_ticks", 0),
        air_cnt,
        Some(kv_int(&steady_kv, "airlock_user_ticks", 0)),
        Some(kv_int(&steady_kv, "airlock_kthread_ticks", 0)),
    );
    let air_u_pss_mib = round_n(air_u_pss_kb as f64 / 1024.0, 2);
    let air_u_rss_mib = round_n(air_u_rss_kb as f64 / 1024.0, 2);
    let air_u_ahp_mib = round_n(air_u_ahp_kb as f64 / 1024.0, 2);
    let air_shm_mib = round_n(air_shm_kb as f64 / 1024.0, 2);
    let air_lmem_mib = round_n(air_lmem_kb as f64 / 1024.0, 2);
    let air_est_mib = round_n(air_est_kb as f64 / 1024.0, 2);
    let air_per_vm_est_mib = if air_cnt > 0 {
        round_n((air_est_kb as f64 / 1024.0) / air_cnt as f64, 2)
    } else {
        0.0
    };
    let air_user_threads = kv_int(&mem_kv, "airlock_user_threads", 0);
    let air_kthreads = kv_int(&mem_kv, "airlock_kthreads", 0);

    let kvm_b = build_timing_boot(&st.markers.l1_split_boot, "kvm");
    let kvm_s = build_timing_shut(&st.markers.l1_split_shutdown, "kvm");
    let kvm_cnt = kvm_b.count.max(0) as u64;
    let kvm_pss_kb = kv_int(&mem_kv, "kvm_pss_kb", 0);
    let kvm_rss_kb = kv_int(&mem_kv, "kvm_rss_kb", 0);
    let kvm_ahp_kb = kv_int(&mem_kv, "kvm_anon_huge_kb", 0);
    let kvm_boot_cpu = build_cpu_block(
        air_boot_wall_ms,
        kv_int(&boot_cpu_kv, "kvm_ticks", 0),
        kvm_cnt,
        None,
        None,
    );
    let kvm_steady_cpu = build_cpu_block(
        air_steady_wall_ms,
        kv_int(&steady_kv, "kvm_ticks", 0),
        kvm_cnt,
        None,
        None,
    );
    let kvm_pss_mib = round_n(kvm_pss_kb as f64 / 1024.0, 2);
    let kvm_rss_mib = round_n(kvm_rss_kb as f64 / 1024.0, 2);
    let kvm_ahp_mib = round_n(kvm_ahp_kb as f64 / 1024.0, 2);
    let kvm_per_vm_pss_mib = if kvm_cnt > 0 {
        round_n((kvm_pss_kb as f64 / 1024.0) / kvm_cnt as f64, 2)
    } else {
        0.0
    };
    let kvm_threads = kv_int(&mem_kv, "kvm_threads", 0);

    let all_b = build_timing_boot(&st.markers.l1_split_boot, "all");
    let all_s = build_timing_shut(&st.markers.l1_split_shutdown, "all");
    let all_boot_cpu = build_cpu_block(
        air_boot_wall_ms,
        kv_int(&boot_cpu_kv, "l1_busy_ticks", 0),
        num_vms.max(1),
        None,
        None,
    );
    let all_steady_cpu = build_cpu_block(
        air_steady_wall_ms,
        kv_int(&steady_kv, "l1_busy_ticks", 0),
        num_vms.max(1),
        None,
        None,
    );
    let mem_used_base_kb = kv_int(&mem_kv, "mem_used_base_kb", 0);
    let mem_used_now_kb = kv_int(&mem_kv, "mem_used_now_kb", 0);
    let shmem_base_kb = kv_int(&mem_kv, "shmem_base_kb", 0);
    let shmem_now_kb = kv_int(&mem_kv, "shmem_now_kb", 0);
    let tmp_base_kb = kv_int(&mem_kv, "tmp_base_kb", 0);
    let tmp_now_kb = kv_int(&mem_kv, "tmp_now_kb", 0);
    let anon_pages_kb = kv_int(&mem_kv, "anon_pages_kb", 0);
    let mem_used_delta_mib = round_n((mem_used_now_kb - mem_used_base_kb).max(0) as f64 / 1024.0, 2);
    let anon_pages_mib = round_n(anon_pages_kb as f64 / 1024.0, 2);
    let shmem_delta_mib = round_n((shmem_now_kb - shmem_base_kb).max(0) as f64 / 1024.0, 2);

    if mode == "mixed" {
        let exp_air = (num_vms + 1) / 2;
        let exp_kvm = num_vms / 2;
        assert!(
            air_cnt == exp_air
                && air_b.alive_ok == exp_air as i64
                && air_s.shutdown_ok == exp_air as i64,
            "mixed airlock count/status mismatch: expected {exp_air}, got count={air_cnt} alive_ok={} shutdown_ok={}",
            air_b.alive_ok,
            air_s.shutdown_ok
        );
        assert!(
            kvm_cnt == exp_kvm
                && kvm_b.alive_ok == exp_kvm as i64
                && kvm_s.shutdown_ok == exp_kvm as i64,
            "mixed kvm count/status mismatch: expected {exp_kvm}, got count={kvm_cnt} alive_ok={} shutdown_ok={}",
            kvm_b.alive_ok,
            kvm_s.shutdown_ok
        );
    }

    let mem_keys = [
        "VmRSS",
        "VmHWM",
        "RssAnon",
        "RssFile",
        "RssShmem",
        "Pss",
        "AnonHugePages",
        "Private_Dirty",
    ];
    let mut mem_stats: Vec<(&str, MemStat)> = Vec::with_capacity(mem_keys.len());
    for &k in &mem_keys {
        let vals: Vec<u64> = samples.iter().map(|s| s.field(k)).collect();
        let med_kib = median_u64(&vals);
        let max_kib = vals.iter().copied().max().unwrap_or(0) as f64;
        mem_stats.push((
            k,
            MemStat {
                median_mib: round_n(med_kib / 1024.0, 2),
                median_gib: round_n(med_kib / (1024.0 * 1024.0), 4),
                max_mib: round_n(max_kib / 1024.0, 2),
                max_gib: round_n(max_kib / (1024.0 * 1024.0), 4),
                median_per_l2_vm_mib: round_n((med_kib / 1024.0) / num_vms as f64, 2),
            },
        ));
    }
    let thread_vals: Vec<u64> = samples.iter().map(|s| s.threads).collect();
    let threads_med = median_u64(&thread_vals) as u64;
    let threads_max = thread_vals.iter().copied().max().unwrap_or(0);

    let l1_boot_r = st.l1_boot_s.map(|x| round_n(x, 3));
    let all_vms_r = st.all_vms_boot_and_verify_s.map(|x| round_n(x, 3));
    let shutdown_r = round_n(shutdown_s, 3);
    let cum_alive_r = round_n(st.cpu_cum_until_alive_s.unwrap_or(0.0), 3);
    let steady_wall_r = round_n(steady_wall_s, 3);
    let steady_cpu_delta_r = round_n(steady_cpu_delta_s, 3);
    let steady_equiv_r = round_n(steady_equiv_cores, 4);
    let steady_pct_1core_r = round_n(steady_cpu_pct_1core, 2);
    let steady_pct_host_r = round_n(steady_cpu_pct_host, 3);

    {
        let jf = File::create(results_json_path)
            .unwrap_or_else(|e| panic!("failed to create results json '{results_json_path}': {e}"));
        let mut w = BufWriter::new(jf);
        (|| -> io::Result<()> {
            writeln!(w, "{{")?;
            writeln!(w, "  \"mode\": {},", json_escape(mode))?;
            writeln!(w, "  \"outer_vcpus\": {outer_vcpus},")?;
            writeln!(w, "  \"outer_ram\": {},", json_escape(outer_ram))?;
            writeln!(w, "  \"num_vms\": {num_vms},")?;
            writeln!(w, "  \"l2_vcpus\": {l2_vcpus},")?;
            writeln!(w, "  \"l2_ram\": {},", json_escape(l2_ram))?;
            writeln!(w, "  \"batch_size\": {batch_size},")?;
            writeln!(w, "  \"sample_secs\": {sample_secs},")?;
            writeln!(w, "  \"host_online_cpus\": {host_online_cpus},")?;

            writeln!(w, "  \"timings_s\": {{")?;
            writeln!(w, "    \"l1_boot_s\": {},", fmt_opt_float(l1_boot_r))?;
            writeln!(
                w,
                "    \"all_vms_boot_and_verify_s\": {},",
                fmt_opt_float(all_vms_r)
            )?;
            writeln!(w, "    \"shutdown_s\": {}", fmt_py_float(shutdown_r))?;
            writeln!(w, "  }},")?;

            writeln!(w, "  \"cpu\": {{")?;
            writeln!(
                w,
                "    \"cumulative_until_all_alive_s\": {},",
                fmt_py_float(cum_alive_r)
            )?;
            writeln!(w, "    \"steady_state_wall_s\": {},", fmt_py_float(steady_wall_r))?;
            writeln!(
                w,
                "    \"steady_state_cpu_delta_s\": {},",
                fmt_py_float(steady_cpu_delta_r)
            )?;
            writeln!(
                w,
                "    \"steady_state_equiv_cores\": {},",
                fmt_py_float(steady_equiv_r)
            )?;
            writeln!(
                w,
                "    \"steady_state_pct_1core\": {},",
                fmt_py_float(steady_pct_1core_r)
            )?;
            writeln!(
                w,
                "    \"steady_state_pct_host\": {}",
                fmt_py_float(steady_pct_host_r)
            )?;
            writeln!(w, "  }},")?;

            writeln!(w, "  \"memory\": {{")?;
            for (k, mstat) in &mem_stats {
                writeln!(w, "    {}: {{", json_escape(k))?;
                writeln!(w, "      \"median_mib\": {},", fmt_py_float(mstat.median_mib))?;
                writeln!(w, "      \"median_gib\": {},", fmt_py_float(mstat.median_gib))?;
                writeln!(w, "      \"max_mib\": {},", fmt_py_float(mstat.max_mib))?;
                writeln!(w, "      \"max_gib\": {},", fmt_py_float(mstat.max_gib))?;
                writeln!(
                    w,
                    "      \"median_per_l2_vm_mib\": {}",
                    fmt_py_float(mstat.median_per_l2_vm_mib)
                )?;
                writeln!(w, "    }},")?;
            }
            writeln!(w, "    \"Threads\": {{")?;
            writeln!(w, "      \"median\": {threads_med},")?;
            writeln!(w, "      \"max\": {threads_max}")?;
            writeln!(w, "    }}")?;
            writeln!(w, "  }},")?;

            writeln!(w, "  \"split\": {{")?;
            writeln!(w, "    \"arbiter\": {{")?;
            writeln!(
                w,
                "      \"active\": {},",
                if arbiter_active { "true" } else { "false" }
            )?;
            writeln!(
                w,
                "      \"line\": {}",
                fmt_opt_str(arbiter_line.as_deref())
            )?;
            writeln!(w, "    }},")?;

            writeln!(w, "    \"airlock\": {{")?;
            writeln!(w, "      \"count\": {air_cnt},")?;
            writeln!(w, "      \"alive_ok\": {},", air_b.alive_ok)?;
            writeln!(w, "      \"shutdown_ok\": {},", air_s.shutdown_ok)?;
            write!(w, "      \"boot_ms\": ")?;
            write_timing_boot_json(&mut w, "      ", &air_b)?;
            writeln!(w, ",")?;
            write!(w, "      \"shutdown_ms\": ")?;
            write_timing_shut_json(&mut w, "      ", &air_s)?;
            writeln!(w, ",")?;
            write!(w, "      \"boot_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &air_boot_cpu)?;
            writeln!(w, ",")?;
            write!(w, "      \"steady_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &air_steady_cpu)?;
            writeln!(w, ",")?;
            writeln!(w, "      \"memory\": {{")?;
            writeln!(w, "        \"user_pss_mib\": {},", fmt_py_float(air_u_pss_mib))?;
            writeln!(w, "        \"user_rss_mib\": {},", fmt_py_float(air_u_rss_mib))?;
            writeln!(w, "        \"user_anon_huge_mib\": {},", fmt_py_float(air_u_ahp_mib))?;
            writeln!(w, "        \"shmem_mib\": {},", fmt_py_float(air_shm_mib))?;
            writeln!(w, "        \"linmem_mib\": {},", fmt_py_float(air_lmem_mib))?;
            writeln!(w, "        \"est_total_mib\": {},", fmt_py_float(air_est_mib))?;
            writeln!(w, "        \"per_vm_est_mib\": {},", fmt_py_float(air_per_vm_est_mib))?;
            writeln!(w, "        \"user_threads\": {air_user_threads},")?;
            writeln!(w, "        \"kthreads\": {air_kthreads},")?;
            writeln!(w, "        \"user_pss_kb\": {air_u_pss_kb},")?;
            writeln!(w, "        \"user_rss_kb\": {air_u_rss_kb},")?;
            writeln!(w, "        \"user_anon_huge_kb\": {air_u_ahp_kb},")?;
            writeln!(w, "        \"shmem_kb\": {air_shm_kb},")?;
            writeln!(w, "        \"linmem_kb\": {air_lmem_kb},")?;
            writeln!(w, "        \"est_mem_kb\": {air_est_kb}")?;
            writeln!(w, "      }}")?;
            writeln!(w, "    }},")?;

            writeln!(w, "    \"kvm\": {{")?;
            writeln!(w, "      \"count\": {kvm_cnt},")?;
            writeln!(w, "      \"alive_ok\": {},", kvm_b.alive_ok)?;
            writeln!(w, "      \"shutdown_ok\": {},", kvm_s.shutdown_ok)?;
            write!(w, "      \"boot_ms\": ")?;
            write_timing_boot_json(&mut w, "      ", &kvm_b)?;
            writeln!(w, ",")?;
            write!(w, "      \"shutdown_ms\": ")?;
            write_timing_shut_json(&mut w, "      ", &kvm_s)?;
            writeln!(w, ",")?;
            write!(w, "      \"boot_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &kvm_boot_cpu)?;
            writeln!(w, ",")?;
            write!(w, "      \"steady_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &kvm_steady_cpu)?;
            writeln!(w, ",")?;
            writeln!(w, "      \"memory\": {{")?;
            writeln!(w, "        \"pss_mib\": {},", fmt_py_float(kvm_pss_mib))?;
            writeln!(w, "        \"rss_mib\": {},", fmt_py_float(kvm_rss_mib))?;
            writeln!(w, "        \"anon_huge_mib\": {},", fmt_py_float(kvm_ahp_mib))?;
            writeln!(w, "        \"per_vm_pss_mib\": {},", fmt_py_float(kvm_per_vm_pss_mib))?;
            writeln!(w, "        \"threads\": {kvm_threads},")?;
            writeln!(w, "        \"pss_kb\": {kvm_pss_kb},")?;
            writeln!(w, "        \"rss_kb\": {kvm_rss_kb},")?;
            writeln!(w, "        \"anon_huge_kb\": {kvm_ahp_kb}")?;
            writeln!(w, "      }}")?;
            writeln!(w, "    }},")?;

            writeln!(w, "    \"all\": {{")?;
            writeln!(w, "      \"count\": {},", all_b.count)?;
            writeln!(w, "      \"alive_ok\": {},", all_b.alive_ok)?;
            writeln!(w, "      \"shutdown_ok\": {},", all_s.shutdown_ok)?;
            write!(w, "      \"boot_ms\": ")?;
            write_timing_boot_json(&mut w, "      ", &all_b)?;
            writeln!(w, ",")?;
            write!(w, "      \"shutdown_ms\": ")?;
            write_timing_shut_json(&mut w, "      ", &all_s)?;
            writeln!(w, ",")?;
            write!(w, "      \"l1_boot_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &all_boot_cpu)?;
            writeln!(w, ",")?;
            write!(w, "      \"l1_steady_cpu\": ")?;
            write_cpu_block_json(&mut w, "      ", &all_steady_cpu)?;
            writeln!(w, ",")?;
            writeln!(w, "      \"l1_memory\": {{")?;
            writeln!(w, "        \"shmem_base_kb\": {shmem_base_kb},")?;
            writeln!(w, "        \"shmem_now_kb\": {shmem_now_kb},")?;
            writeln!(w, "        \"tmp_base_kb\": {tmp_base_kb},")?;
            writeln!(w, "        \"tmp_now_kb\": {tmp_now_kb},")?;
            writeln!(w, "        \"mem_used_base_kb\": {mem_used_base_kb},")?;
            writeln!(w, "        \"mem_used_now_kb\": {mem_used_now_kb},")?;
            writeln!(w, "        \"mem_used_delta_mib\": {},", fmt_py_float(mem_used_delta_mib))?;
            writeln!(w, "        \"anon_pages_mib\": {},", fmt_py_float(anon_pages_mib))?;
            writeln!(w, "        \"shmem_delta_mib\": {},", fmt_py_float(shmem_delta_mib))?;
            writeln!(w, "        \"linmem_mib\": {}", fmt_py_float(air_lmem_mib))?;
            writeln!(w, "      }}")?;
            writeln!(w, "    }}")?;
            writeln!(w, "  }},")?;

            writeln!(w, "  \"markers\": {{")?;
            writeln!(w, "    \"l1_arbiter\": {},", fmt_opt_str(st.markers.l1_arbiter.as_deref()))?;
            writeln!(w, "    \"l1_ready\": {},", fmt_opt_str(st.markers.l1_ready.as_deref()))?;
            writeln!(w, "    \"l1_boot_cpu\": {},", fmt_opt_str(st.markers.l1_boot_cpu.as_deref()))?;
            write!(w, "    \"l1_split_boot\": ")?;
            write_split_kv_map_json(&mut w, "    ", &st.markers.l1_split_boot)?;
            writeln!(w, ",")?;
            writeln!(w, "    \"l1_meminfo\": {},", fmt_opt_str(st.markers.l1_meminfo.as_deref()))?;
            writeln!(
                w,
                "    \"l1_airlock_stats\": {},",
                fmt_opt_str(st.markers.l1_airlock_stats.as_deref())
            )?;
            writeln!(w, "    \"all_alive\": {},", fmt_opt_str(st.markers.all_alive.as_deref()))?;
            writeln!(
                w,
                "    \"l1_split_steady\": {},",
                fmt_opt_str(st.markers.l1_split_steady.as_deref())
            )?;
            writeln!(
                w,
                "    \"l1_split_mem\": {},",
                fmt_opt_str(st.markers.l1_split_mem.as_deref())
            )?;
            write!(w, "    \"l1_split_shutdown\": ")?;
            write_split_kv_map_json(&mut w, "    ", &st.markers.l1_split_shutdown)?;
            writeln!(w, ",")?;
            writeln!(
                w,
                "    \"clean_shutdown\": {}",
                fmt_opt_str(st.markers.clean_shutdown.as_deref())
            )?;
            writeln!(w, "  }},")?;

            if samples.is_empty() {
                writeln!(w, "  \"samples\": []")?;
            } else {
                writeln!(w, "  \"samples\": [")?;
                for (idx, s) in samples.iter().enumerate() {
                    let comma = if idx + 1 < samples.len() { "," } else { "" };
                    writeln!(w, "    {{")?;
                    writeln!(w, "      \"VmRSS_kib\": {},", s.vm_rss_kib)?;
                    writeln!(w, "      \"VmHWM_kib\": {},", s.vm_hwm_kib)?;
                    writeln!(w, "      \"RssAnon_kib\": {},", s.rss_anon_kib)?;
                    writeln!(w, "      \"RssFile_kib\": {},", s.rss_file_kib)?;
                    writeln!(w, "      \"RssShmem_kib\": {},", s.rss_shmem_kib)?;
                    writeln!(w, "      \"Pss_kib\": {},", s.pss_kib)?;
                    writeln!(w, "      \"AnonHugePages_kib\": {},", s.anon_huge_pages_kib)?;
                    writeln!(w, "      \"Private_Dirty_kib\": {},", s.private_dirty_kib)?;
                    writeln!(w, "      \"Threads\": {}", s.threads)?;
                    writeln!(w, "    }}{comma}")?;
                }
                writeln!(w, "  ]")?;
            }
            writeln!(w, "}}")?;
            w.flush()
        })()
        .unwrap_or_else(|e| panic!("failed writing results json '{results_json_path}': {e}"));
    }

    let fmt_opt_summary_s = |v: Option<f64>| -> String {
        match v {
            Some(x) => fmt_py_float(x),
            None => "None".to_string(),
        }
    };
    println!();
    println!("================================================================================");
    println!("SUMMARY: mode={mode} num_vms={num_vms} ({l2_vcpus} vCPU, {l2_ram}) outer=({outer_vcpus} vCPUs, {outer_ram})");
    println!("================================================================================");
    println!(
        "Timings (s)      : L1_boot={}s  All_L2_boot+verify={}s  Shutdown={}s",
        fmt_opt_summary_s(l1_boot_r),
        fmt_opt_summary_s(all_vms_r),
        fmt_py_float(shutdown_r),
    );
    println!(
        "Host CHV CPU     : cumulative_to_alive={}s  steady_idle={:.2}% (1 core) / {:.4} cores / {:.3}% of {} host cores",
        fmt_py_float(cum_alive_r),
        steady_cpu_pct_1core,
        steady_equiv_cores,
        steady_cpu_pct_host,
        host_online_cpus,
    );
    for (k, mstat) in &mem_stats {
        println!(
            "Host {k:<13}: med={:.2} MiB ({:.3} GiB)  max={:.2} MiB  per_L2_VM={:.2} MiB",
            mstat.median_mib, mstat.median_gib, mstat.max_mib, mstat.median_per_l2_vm_mib,
        );
    }
    println!("Host CHV Threads : med={threads_med}  max={threads_max}");
    if let Some(ref s) = st.markers.l1_meminfo {
        println!("{s}");
    }
    if let Some(ref s) = st.markers.l1_airlock_stats {
        println!("{s}");
    }
    if st.markers.l1_arbiter.is_some() {
        let line_disp = arbiter_line.as_deref().unwrap_or("None");
        println!(
            "L1 Arbiter       : active={} ({line_disp})",
            if arbiter_active { "True" } else { "False" }
        );
    }
    println!("--- L1 Per-Hypervisor Split Metrics ---");
    if air_cnt > 0 {
        println!(
            "Airlock ({air_cnt:>3} VMs): boot_ok={}/{air_cnt} boot_ms(med={}, p95={}, max={}, wall={})  shut_ok={}/{air_cnt} shut_ms(med={}, max={}, wall={})",
            air_b.alive_ok,
            fmt_py_float(air_b.median),
            fmt_py_float(air_b.p95),
            fmt_py_float(air_b.max),
            fmt_py_float(air_b.wall),
            air_s.shutdown_ok,
            fmt_py_float(air_s.median),
            fmt_py_float(air_s.max),
            fmt_py_float(air_s.wall),
        );
        println!(
            "  Airlock L1 CPU : boot={:.2}s (user={:.2}s, kthread={:.2}s, {:.1}ms/VM)  steady_idle={:.2}% 1-core ({:.3}%/VM; user_ticks={}, kthread_ticks={})",
            air_boot_cpu.cpu_s,
            air_boot_cpu.user_cpu_s.unwrap_or(0.0),
            air_boot_cpu.kthread_cpu_s.unwrap_or(0.0),
            air_boot_cpu.per_vm_cpu_ms,
            air_steady_cpu.pct_1core,
            air_steady_cpu.per_vm_pct_1core,
            air_steady_cpu.user_ticks.unwrap_or(0),
            air_steady_cpu.kthread_ticks.unwrap_or(0),
        );
        println!(
            "  Airlock L1 Mem : est_total={:.2} MiB ({:.2} MiB/VM) = user_pss({:.2}) + shmem({:.2}) + linmem({:.2}) MiB  threads(user={air_user_threads}, kthreads={air_kthreads})",
            air_est_mib,
            air_per_vm_est_mib,
            air_u_pss_mib,
            air_shm_mib,
            air_lmem_mib,
        );
    }
    if kvm_cnt > 0 {
        println!(
            "KVM     ({kvm_cnt:>3} VMs): boot_ok={}/{kvm_cnt} boot_ms(med={}, p95={}, max={}, wall={})  shut_ok={}/{kvm_cnt} shut_ms(med={}, max={}, wall={})",
            kvm_b.alive_ok,
            fmt_py_float(kvm_b.median),
            fmt_py_float(kvm_b.p95),
            fmt_py_float(kvm_b.max),
            fmt_py_float(kvm_b.wall),
            kvm_s.shutdown_ok,
            fmt_py_float(kvm_s.median),
            fmt_py_float(kvm_s.max),
            fmt_py_float(kvm_s.wall),
        );
        println!(
            "  KVM L1 CPU     : boot={:.2}s ({:.1}ms/VM)  steady_idle={:.2}% 1-core ({:.3}%/VM; ticks={})",
            kvm_boot_cpu.cpu_s,
            kvm_boot_cpu.per_vm_cpu_ms,
            kvm_steady_cpu.pct_1core,
            kvm_steady_cpu.per_vm_pct_1core,
            kvm_steady_cpu.ticks,
        );
        println!(
            "  KVM L1 Mem     : pss={:.2} MiB ({:.2} MiB/VM, rss={:.2} MiB, anon_huge={:.2} MiB)  threads={kvm_threads}",
            kvm_pss_mib,
            kvm_per_vm_pss_mib,
            kvm_rss_mib,
            kvm_ahp_mib,
        );
    }
    println!(
        "L1 Totals        : used_delta={:.2} MiB  anon_pages={:.2} MiB  shmem_delta={:.2} MiB  boot_busy={:.2}s  steady_busy={:.2}% 1-core",
        mem_used_delta_mib,
        anon_pages_mib,
        shmem_delta_mib,
        all_boot_cpu.cpu_s,
        all_steady_cpu.pct_1core,
    );
    println!("Serial log       : {serial_log_path}");
    println!("Results JSON     : {results_json_path}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_online_cpus_and_median() {
        assert_eq!(parse_online_cpus_str("0-63\n"), 64);
        assert_eq!(parse_online_cpus_str("0-3,8-15,20"), 13);
        assert_eq!(median_u64(&[10, 30, 20]), 20.0);
        assert_eq!(median_u64(&[10, 20, 30, 40]), 25.0);
    }

    #[test]
    fn test_parse_kv_quotes_and_spaces() {
        let line = r#"L1_ARBITER active=1 line="[    0.43] airlock: loaded (vmx)""#;
        let kv = parse_kv(line);
        assert_eq!(kv_get(&kv, "active"), Some("1"));
        assert_eq!(
            kv_get(&kv, "line"),
            Some("[    0.43] airlock: loaded (vmx)")
        );
    }

    #[test]
    fn test_parse_kb_fields_and_json_helpers() {
        let txt = "VmRSS:\t  802640 kB\nThreads:\t14\n";
        let map = parse_kb_fields_from_str(txt, &["VmRSS", "Threads"]);
        assert_eq!(map.get("VmRSS"), Some(&802640));
        assert_eq!(map.get("Threads"), Some(&14));
        assert_eq!(fmt_py_float(round_n(0.0, 3)), "0.0");
        assert_eq!(fmt_py_float(round_n(320.0, 3)), "320.0");
        assert_eq!(fmt_py_float(round_n(0.6104, 3)), "0.61");
        assert_eq!(json_escape("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
