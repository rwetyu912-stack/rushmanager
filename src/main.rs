// RushManager 2.0 — process manager GUI (eframe/egui).
// Data dari /proc + /etc/passwd, log sistem via journalctl di background thread.

use eframe::egui;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::process::Command as SysCommand;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn setpriority(which: i32, who: i32, prio: i32) -> i32;
}

const PRIO_PROCESS: i32 = 0;
const PAGE_KB: f64 = 4096.0 / 1024.0;
const MAX_LOG: usize = 100;

// ------------------------------------------------------------------ data ----

#[derive(Clone, Copy)]
struct CpuSnap {
    active: u64,
    total: u64,
}

#[derive(Clone)]
struct ProcInfo {
    pid: i32,
    user: String,
    state: char,
    ticks: u64,
    rss: u64,
    cmd: String,
    cpu: f64,
    mem: f64,
}

struct Snapshot {
    ncpu: usize,
    total_pct: f64,
    core_pct: Vec<f64>,
    mem_total: u64,
    mem_avail: u64,
    swap_total: u64,
    swap_free: u64,
    uptime: f64,
    load: [f64; 3],
    // Byte/detik (disk & jaringan) — dihitung dari selisih counter /proc.
    io_read: f64,
    io_write: f64,
    net_rx: f64,
    net_tx: f64,
    procs: Vec<ProcInfo>,
}

struct Prev {
    cpu: Vec<CpuSnap>,
    ticks: HashMap<i32, u64>,
    at: Instant,
    io: (u64, u64),
    net: (u64, u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Cpu,
    Mem,
    Pid,
    Name,
}

impl Sort {
    fn label(self) -> &'static str {
        match self {
            Sort::Cpu => "CPU%",
            Sort::Mem => "MEM%",
            Sort::Pid => "PID",
            Sort::Name => "COMMAND",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    Processes,
    Overview,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Info,
    Warn,
    Err,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Err => "ERR",
        }
    }
    fn color(self) -> egui::Color32 {
        match self {
            Level::Info => egui::Color32::from_gray(150),
            Level::Warn => egui::Color32::from_rgb(255, 200, 110),
            Level::Err => egui::Color32::from_rgb(255, 120, 120),
        }
    }
}

#[derive(Clone)]
struct LogEntry {
    time: String,
    level: Level,
    msg: String,
}

struct LogBuf {
    entries: VecDeque<LogEntry>,
}

impl LogBuf {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_LOG),
        }
    }
    fn push(&mut self, level: Level, msg: impl Into<String>) {
        if self.entries.len() >= MAX_LOG {
            self.entries.pop_front();
        }
        self.entries.push_back(LogEntry {
            time: now_hms(),
            level,
            msg: msg.into(),
        });
    }
}

fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        % 86400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn kv(data: &str, key: &str) -> u64 {
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn parse_cpu(data: &str) -> Vec<CpuSnap> {
    let mut v = Vec::new();
    for line in data.lines() {
        if !line.starts_with("cpu") {
            continue;
        }
        let mut it = line.split_whitespace();
        if it.next().is_none() {
            continue;
        }
        let mut n = [0u64; 8];
        for slot in n.iter_mut() {
            match it.next().and_then(|x| x.parse::<u64>().ok()) {
                Some(x) => *slot = x,
                None => break,
            }
        }
        let idle = n[3].saturating_add(n[4]);
        let total = n.iter().fold(0u64, |a, x| a.saturating_add(*x));
        v.push(CpuSnap {
            active: total.saturating_sub(idle),
            total,
        });
    }
    v
}

fn users_map() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if let Ok(s) = fs::read_to_string("/etc/passwd") {
        for line in s.lines() {
            let mut p = line.split(':');
            let name = p.next();
            let _ = p.next();
            let uid = p.next();
            if let (Some(n), Some(u)) = (name, uid) {
                if let Ok(id) = u.parse::<u32>() {
                    m.insert(id, n.to_string());
                }
            }
        }
    }
    m
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn collect_procs(users: &HashMap<u32, String>) -> Vec<ProcInfo> {
    let mut v = Vec::new();
    let rd = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(_) => return v,
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid: i32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let base = format!("/proc/{}", pid);
        let stat = match fs::read_to_string(format!("{}/stat", base)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let open = match stat.find('(') {
            Some(i) => i + 1,
            None => continue,
        };
        let close = match stat.rfind(')') {
            Some(i) if i >= open => i,
            _ => continue,
        };
        let comm = sanitize(&stat[open..close]);
        let f: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        if f.len() < 22 {
            continue;
        }
        let state = f[0].chars().next().unwrap_or('?');
        let utime = f[11].parse::<u64>().unwrap_or(0);
        let stime = f[12].parse::<u64>().unwrap_or(0);
        let rss = f[21].parse::<u64>().unwrap_or(0);
        let uid = fs::metadata(&base).map(|m| m.uid()).unwrap_or(0);
        let user = users.get(&uid).cloned().unwrap_or_else(|| uid.to_string());

        let raw = fs::read(format!("{}/cmdline", base)).unwrap_or_default();
        let lossy = String::from_utf8_lossy(&raw);
        let parts: Vec<&str> = lossy.split('\0').filter(|x| !x.is_empty()).collect();
        let cmd = if parts.is_empty() {
            format!("[{}]", comm)
        } else {
            sanitize(&parts.join(" "))
        };

        v.push(ProcInfo {
            pid,
            user,
            state,
            ticks: utime.saturating_add(stime),
            rss,
            cmd,
            cpu: 0.0,
            mem: 0.0,
        });
    }
    v
}

fn sample(prev: &mut Prev, users: &HashMap<u32, String>) -> Snapshot {
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    let cpu_now = parse_cpu(&stat);

    let total = cpu_now.first().map(|c| c.total).unwrap_or(0);
    let active = cpu_now.first().map(|c| c.active).unwrap_or(0);
    let old_total = prev.cpu.first().map(|c| c.total).unwrap_or(0);
    let old_active = prev.cpu.first().map(|c| c.active).unwrap_or(0);
    let d_total = total.saturating_sub(old_total);
    let d_active = active.saturating_sub(old_active);
    let total_pct = if d_total > 0 {
        (d_active as f64 / d_total as f64) * 100.0
    } else {
        0.0
    };

    let ncpu = cpu_now.len().saturating_sub(1).max(1);
    let mut core_pct = Vec::with_capacity(ncpu);
    for (i, c) in cpu_now.iter().enumerate().skip(1) {
        if let Some(o) = prev.cpu.get(i) {
            let dt = c.total.saturating_sub(o.total);
            let da = c.active.saturating_sub(o.active);
            core_pct.push(if dt > 0 {
                (da as f64 / dt as f64) * 100.0
            } else {
                0.0
            });
        } else {
            core_pct.push(0.0);
        }
    }

    let mem = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_total = kv(&mem, "MemTotal:");
    let mem_avail = kv(&mem, "MemAvailable:");
    let swap_total = kv(&mem, "SwapTotal:");
    let swap_free = kv(&mem, "SwapFree:");

    let mut procs = collect_procs(users);
    let mut ticks_now = HashMap::with_capacity(procs.len());
    for p in procs.iter_mut() {
        ticks_now.insert(p.pid, p.ticks);
        let old = prev.ticks.get(&p.pid).copied().unwrap_or(p.ticks);
        let d = p.ticks.saturating_sub(old);
        p.cpu = if d_total > 0 {
            (d as f64 / d_total as f64) * 100.0 * ncpu as f64
        } else {
            0.0
        };
        p.mem = if mem_total > 0 {
            p.rss as f64 * PAGE_KB / mem_total as f64 * 100.0
        } else {
            0.0
        };
    }
    prev.cpu = cpu_now;
    prev.ticks = ticks_now;

    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok()))
        .unwrap_or(0.0);
    let la = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let lv: Vec<f64> = la
        .split_whitespace()
        .take(3)
        .filter_map(|x| x.parse().ok())
        .collect();
    let load = [
        lv.first().copied().unwrap_or(0.0),
        lv.get(1).copied().unwrap_or(0.0),
        lv.get(2).copied().unwrap_or(0.0),
    ];

    // Disk I/O: /proc/diskstats kolom sectors read[5] & written[9] (512 B).
    let mut sectors_r = 0u64;
    let mut sectors_w = 0u64;
    for line in fs::read_to_string("/proc/diskstats").unwrap_or_default().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 9 && !f[2].starts_with("loop") && !f[2].starts_with("ram") {
            sectors_r += f[5].parse().unwrap_or(0);
            sectors_w += f[9].parse().unwrap_or(0);
        }
    }
    let io_now = (sectors_r * 512, sectors_w * 512);

    // Trafik jaringan: /proc/net/dev, rx[0] & tx[8], tanpa loopback.
    let mut net_r = 0u64;
    let mut net_t = 0u64;
    for line in fs::read_to_string("/proc/net/dev").unwrap_or_default().lines().skip(2) {
        if let Some((name, data)) = line.split_once(':') {
            if name.trim() == "lo" { continue; }
            let f: Vec<&str> = data.split_whitespace().collect();
            if f.len() > 8 {
                net_r += f[0].parse().unwrap_or(0);
                net_t += f[8].parse().unwrap_or(0);
            }
        }
    }
    let net_now = (net_r, net_t);

    let now = Instant::now();
    let secs = now.duration_since(prev.at).as_secs_f64().max(0.001);
    let rate = |cur: u64, old: u64| (cur.saturating_sub(old)) as f64 / secs;
    let io_read = rate(io_now.0, prev.io.0);
    let io_write = rate(io_now.1, prev.io.1);
    let net_rx = rate(net_now.0, prev.net.0);
    let net_tx = rate(net_now.1, prev.net.1);
    prev.at = now;
    prev.io = io_now;
    prev.net = net_now;

    Snapshot {
        ncpu,
        total_pct,
        core_pct,
        mem_total,
        mem_avail,
        swap_total,
        swap_free,
        uptime,
        load,
        io_read,
        io_write,
        net_rx,
        net_tx,
        procs,
    }
}

fn sort_procs(procs: &mut [ProcInfo], s: Sort, ncpu: usize, solaris: bool) {
    let div = if solaris { ncpu.max(1) as f64 } else { 1.0 };
    match s {
        Sort::Cpu => procs.sort_by(|a, b| {
            (b.cpu / div)
                .total_cmp(&(a.cpu / div))
                .then_with(|| b.ticks.cmp(&a.ticks))
                .then_with(|| a.pid.cmp(&b.pid))
        }),
        Sort::Mem => procs.sort_by(|a, b| {
            b.mem.total_cmp(&a.mem)
                .then_with(|| b.rss.cmp(&a.rss))
                .then_with(|| a.pid.cmp(&b.pid))
        }),
        Sort::Pid => procs.sort_by(|a, b| a.pid.cmp(&b.pid)),
        Sort::Name => procs.sort_by(|a, b| a.cmd.cmp(&b.cmd).then_with(|| a.pid.cmp(&b.pid))),
    }
}

fn human_uptime(sec: f64) -> String {
    let t = if sec.is_finite() && sec > 0.0 { sec as u64 } else { 0 };
    let d = t / 86400;
    let h = (t % 86400) / 3600;
    let m = (t % 3600) / 60;
    let ss = t % 60;
    if d > 0 {
        format!("{}d {:02}h {:02}m", d, h, m)
    } else if h > 0 {
        format!("{}h {:02}m", h, m)
    } else {
        format!("{}m {:02}s", m, ss)
    }
}

fn fmt_rate(bps: f64) -> String {
    if bps < 1024.0 {
        format!("{:.0} B/s", bps)
    } else if bps < 1048576.0 {
        format!("{:.1} KiB/s", bps / 1024.0)
    } else {
        format!("{:.2} MiB/s", bps / 1048576.0)
    }
}

fn fmt_gib(kb: u64) -> String {
    format!("{:.2} GiB", kb as f64 / 1048576.0)
}

fn trunc_ellipsis(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_string();
    }
    if max <= 3 {
        return ".".repeat(max);
    }
    let head: String = s.chars().take(max - 3).collect();
    format!("{}...", head)
}

fn short_cmd(s: &str) -> String {
    let first = s.split_whitespace().next().unwrap_or("");
    trunc_ellipsis(first, 18)
}

fn pct_color(p: f64) -> egui::Color32 {
    let p = if p.is_finite() { p.clamp(0.0, 100.0) } else { 0.0 };
    if p >= 90.0 {
        egui::Color32::from_rgb(255, 105, 105)
    } else if p >= 60.0 {
        egui::Color32::from_rgb(255, 155, 90)
    } else if p >= 25.0 {
        egui::Color32::from_rgb(255, 210, 110)
    } else {
        egui::Color32::from_rgb(130, 220, 165)
    }
}

fn state_color(state: char) -> egui::Color32 {
    match state {
        'R' => egui::Color32::from_rgb(130, 220, 165),
        'D' => egui::Color32::from_rgb(255, 120, 220),
        'Z' => egui::Color32::from_rgb(255, 90, 90),
        'S' => egui::Color32::from_rgb(255, 210, 110),
        _ => egui::Color32::from_gray(150),
    }
}

fn frac(p: f64) -> f32 {
    let p = if p.is_finite() { p.clamp(0.0, 100.0) } else { 0.0 };
    (p / 100.0) as f32
}

fn spawn_syslog() -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut last = String::new();
        loop {
            std::thread::sleep(Duration::from_secs(4));
            let out = SysCommand::new("journalctl")
                .args(["-n", "20", "--no-pager", "-p", "warning..err"])
                .output();
            let Ok(out) = out else { continue };
            if !out.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
            let fresh: Vec<String> = if last.is_empty() {
                lines.last().cloned().into_iter().collect()
            } else {
                match lines.iter().position(|l| l == &last) {
                    Some(i) => lines.iter().skip(i + 1).cloned().collect(),
                    None => lines.last().cloned().into_iter().collect(),
                }
            };
            for line in fresh {
                if line.trim().is_empty() {
                    continue;
                }
                if tx.send(line.clone()).is_err() {
                    break;
                }
                last = line;
            }
        }
    });
    rx
}

// -------------------------------------------------------------------- app ----

struct RushManager {
    snap: Snapshot,
    prev: Prev,
    users: HashMap<u32, String>,
    last: Instant,
    sort: Sort,
    view: View,
    selected: usize,
    filter: String,
    filter_focused: bool,
    status: String,
    confirm_kill: Option<(i32, i32)>, // (pid, signal)
    renice_pid: Option<i32>,
    renice_value: i32,
    show_log: bool,
    solaris: bool,
    refresh_secs: u64, // 0 = pause
    log: LogBuf,
    selected_log: Option<usize>,
    syslog_rx: Receiver<String>,
    load_alert: bool,
    high_cpu_prev: HashSet<i32>,
}

impl RushManager {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let users = users_map();
        let mut prev = Prev {
            cpu: Vec::new(),
            ticks: HashMap::new(),
            at: Instant::now(),
            io: (0, 0),
            net: (0, 0),
        };
        let mut snap = sample(&mut prev, &users);
        sort_procs(&mut snap.procs, Sort::Cpu, snap.ncpu, false);
        let mut log = LogBuf::new();
        log.push(Level::Info, "RushManager 3.0 started");
        let view = if std::env::var("RM_VIEW").as_deref() == Ok("overview") {
            View::Overview
        } else {
            View::Processes
        };
        let show_log = std::env::var("RM_LOG").as_deref() == Ok("1");
        let solaris = std::env::var("RM_SOLARIS").as_deref() == Ok("1");
        Self {
            snap,
            prev,
            users,
            last: Instant::now(),
            sort: Sort::Cpu,
            view,
            selected: 0,
            filter: String::new(),
            filter_focused: false,
            status: String::from("Ready — klik baris untuk memilih proses"),
            confirm_kill: None,
            renice_pid: None,
            renice_value: 0,
            show_log,
            solaris,
            refresh_secs: 1,
            log,
            selected_log: None,
            syslog_rx: spawn_syslog(),
            load_alert: false,
            high_cpu_prev: HashSet::new(),
        }
    }

    fn shown_cpu(&self, p: &ProcInfo) -> f64 {
        if self.solaris {
            p.cpu / self.snap.ncpu.max(1) as f64
        } else {
            p.cpu
        }
    }

    fn set_sort(&mut self, s: Sort) {
        self.sort = s;
        sort_procs(&mut self.snap.procs, s, self.snap.ncpu, self.solaris);
        self.selected = 0;
        self.status = format!("Sorted by {}", s.label());
        self.log.push(Level::Info, format!("Sort -> {}", s.label()));
    }

    fn request_kill(&mut self, sig: i32) {
        let max = self.snap.procs.len().saturating_sub(1);
        self.selected = self.selected.min(max);
        if let Some(p) = self.snap.procs.get(self.selected) {
            self.confirm_kill = Some((p.pid, sig));
        }
    }

    fn do_kill(&mut self, pid: i32, sig: i32) {
        if pid > 1 && pid != std::process::id() as i32 {
            let rc = unsafe { kill(pid, sig) };
            let name = if sig == 9 { "SIGKILL" } else { "SIGTERM" };
            if rc == 0 {
                self.status = format!("{} -> PID {}", name, pid);
                self.log.push(Level::Warn, format!("{} -> PID {}", name, pid));
            } else {
                self.status = format!("{} failed for PID {}", name, pid);
                self.log.push(Level::Err, format!("{} failed for PID {}", name, pid));
            }
        } else {
            self.status = String::from("Refusing: PID <= 1 or self");
            self.log.push(Level::Err, "Refused kill: PID <= 1 or self");
        }
        self.confirm_kill = None;
    }

    fn request_renice(&mut self) {
        let max = self.snap.procs.len().saturating_sub(1);
        self.selected = self.selected.min(max);
        if let Some(p) = self.snap.procs.get(self.selected) {
            self.renice_pid = Some(p.pid);
            self.renice_value = 0;
        }
    }

    fn do_renice(&mut self, pid: i32, prio: i32) {
        if pid > 1 && pid != std::process::id() as i32 {
            let rc = unsafe { setpriority(PRIO_PROCESS, pid, prio.clamp(-20, 19)) };
            if rc == 0 {
                self.status = format!("renice {} -> PID {}", prio.clamp(-20, 19), pid);
                self.log.push(Level::Info, format!("renice {} -> PID {}", prio, pid));
            } else {
                self.status = format!("renice failed for PID {}", pid);
                self.log.push(Level::Err, format!("renice failed for PID {}", pid));
            }
        } else {
            self.status = String::from("Refusing: PID <= 1 or self");
        }
        self.renice_pid = None;
    }

    fn refresh(&mut self) {
        self.snap = sample(&mut self.prev, &self.users);
        sort_procs(&mut self.snap.procs, self.sort, self.snap.ncpu, self.solaris);
        self.last = Instant::now();
        let max = self.snap.procs.len().saturating_sub(1);
        if self.selected > max {
            self.selected = max;
        }

        // Log internal: lonjakan load
        let load1 = self.snap.load[0];
        if load1 > self.snap.ncpu as f64 && !self.load_alert {
            self.log.push(
                Level::Warn,
                format!("Load {:.2} > {} cores", load1, self.snap.ncpu),
            );
            self.load_alert = true;
        } else if load1 <= self.snap.ncpu as f64 {
            self.load_alert = false;
        }

        // Log internal: proses high-CPU muncul / hilang
        let mut now_high = HashSet::new();
        for p in &self.snap.procs {
            if self.shown_cpu(p) > 50.0 {
                now_high.insert(p.pid);
                if !self.high_cpu_prev.contains(&p.pid) {
                    self.log.push(
                        Level::Info,
                        format!("High-CPU process {} ({})", p.pid, short_cmd(&p.cmd)),
                    );
                }
            }
        }
        for pid in self.high_cpu_prev.iter() {
            if !now_high.contains(pid) {
                self.log.push(Level::Info, format!("Process {} left high-CPU", pid));
            }
        }
        self.high_cpu_prev = now_high;

        // Log sistem dari thread (non-blocking)
        while let Ok(line) = self.syslog_rx.try_recv() {
            let low = line.to_lowercase();
            let level = if low.contains("err") || low.contains("fail") {
                Level::Err
            } else if low.contains("warn") {
                Level::Warn
            } else {
                Level::Info
            };
            self.log.push(level, line.trim().to_string());
        }
    }

    fn state_counts(&self) -> [usize; 5] {
        let mut c = [0usize; 5];
        for p in &self.snap.procs {
            let i = match p.state {
                'R' => 0,
                'S' => 1,
                'D' => 2,
                'Z' => 3,
                'I' => 4,
                _ => 1,
            };
            c[i] += 1;
        }
        c
    }

    fn summary_bar(&self, ui: &mut egui::Ui) {
        let c = self.state_counts();
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new(format!("{} procs", self.snap.procs.len())).strong());
            ui.separator();
            ui.label(format!("R {}  S {}  D {}  Z {}  I {}", c[0], c[1], c[2], c[3], c[4]));
            ui.separator();
            ui.label(format!(
                "up {} | load {:.2} {:.2} {:.2}",
                human_uptime(self.snap.uptime),
                self.snap.load[0],
                self.snap.load[1],
                self.snap.load[2]
            ));
            ui.separator();
            ui.label(format!(
                "io R {} W {} | net ↓ {} ↑ {}",
                fmt_rate(self.snap.io_read),
                fmt_rate(self.snap.io_write),
                fmt_rate(self.snap.net_rx),
                fmt_rate(self.snap.net_tx)
            ));
            ui.separator();
            let mut by_cpu: Vec<&ProcInfo> = self.snap.procs.iter().collect();
            by_cpu.sort_by(|a, b| self.shown_cpu(b).total_cmp(&self.shown_cpu(a)));
            if let Some(p) = by_cpu.first() {
                ui.label(format!(
                    "TOP CPU {} {} {:.1}%",
                    p.pid,
                    short_cmd(&p.cmd),
                    self.shown_cpu(p)
                ));
            }
            let mut by_mem: Vec<&ProcInfo> = self.snap.procs.iter().collect();
            by_mem.sort_by(|a, b| b.mem.total_cmp(&a.mem));
            if let Some(p) = by_mem.first() {
                ui.label(format!("TOP MEM {} {} {:.1}%", p.pid, short_cmd(&p.cmd), p.mem));
            }
        });
    }

    fn log_ui(&mut self, ui: &mut egui::Ui, rows: usize) {
        egui::Frame::new()
            .fill(egui::Color32::from_gray(26))
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("System Log").weak().italics());
                    ui.label(egui::RichText::new(format!("({})", self.log.entries.len())).weak());
                });
                let start = self.log.entries.len().saturating_sub(rows);
                let mut clicked = None;
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for (i, e) in self.log.entries.iter().enumerate().skip(start) {
                            if ui.add(egui::Button::new(
                                egui::RichText::new(format!(
                                    "{} {} {}",
                                    e.time,
                                    e.level.label(),
                                    trunc_ellipsis(&e.msg, 110)
                                ))
                                .color(egui::Color32::from_gray(190))
                            ).frame(false).wrap_mode(egui::TextWrapMode::Extend)).clicked() {
                                clicked = Some(i);
                            }
                        }
                    });
                if let Some(i) = clicked {
                    self.selected_log = Some(i);
                }
            });
    }

    fn overview_ui(&mut self, ui: &mut egui::Ui) {
        let mem_used = self.snap.mem_total.saturating_sub(self.snap.mem_avail);
        let mem_pct = if self.snap.mem_total > 0 {
            mem_used as f64 / self.snap.mem_total as f64 * 100.0
        } else {
            0.0
        };
        let swp_used = self.snap.swap_total.saturating_sub(self.snap.swap_free);
        let swp_pct = if self.snap.swap_total > 0 {
            swp_used as f64 / self.snap.swap_total as f64 * 100.0
        } else {
            0.0
        };

        ui.columns(3, |cols| {
            cols[0].group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong("CPU");
                ui.add(egui::ProgressBar::new(frac(self.snap.total_pct))
                    .desired_width(ui.available_width())
                    .desired_height(16.0)
                    .text(format!("{:.1}%", self.snap.total_pct)));
            });
            cols[1].group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong("MEMORY");
                ui.add(egui::ProgressBar::new(frac(mem_pct))
                    .desired_width(ui.available_width())
                    .desired_height(16.0)
                    .text(format!("{} / {} ({:.1}%)", fmt_gib(mem_used), fmt_gib(self.snap.mem_total), mem_pct)));
            });
            cols[2].group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong("SWAP");
                ui.add(egui::ProgressBar::new(frac(swp_pct))
                    .desired_width(ui.available_width())
                    .desired_height(16.0)
                    .text(format!("{} / {} ({:.1}%)", fmt_gib(swp_used), fmt_gib(self.snap.swap_total), swp_pct)));
            });
        });
        ui.add_space(6.0);
        self.summary_bar(ui);
        ui.separator();

        let c = self.state_counts();
        ui.horizontal(|ui| {
            for (label, n, col) in [
                ("R", c[0], state_color('R')),
                ("S", c[1], state_color('S')),
                ("D", c[2], state_color('D')),
                ("Z", c[3], state_color('Z')),
                ("I", c[4], state_color('I')),
            ] {
                ui.label(egui::RichText::new(format!("{} {}", label, n)).color(col).strong());
                ui.separator();
            }
        });
        ui.separator();

        let mut by_cpu: Vec<&ProcInfo> = self.snap.procs.iter().collect();
        by_cpu.sort_by(|a, b| self.shown_cpu(b).total_cmp(&self.shown_cpu(a)));
        let mut by_mem: Vec<&ProcInfo> = self.snap.procs.iter().collect();
        by_mem.sort_by(|a, b| b.mem.total_cmp(&a.mem));

        ui.columns(2, |cols| {
            cols[0].strong("Top 5 CPU");
            egui::Grid::new("top_cpu").num_columns(3).striped(true).show(&mut cols[0], |ui| {
                for p in by_cpu.iter().take(5) {
                    ui.label(p.pid.to_string());
                    ui.label(trunc_ellipsis(&p.cmd, 22));
                    ui.add(egui::Label::new(
                        egui::RichText::new(format!("{:.1}%", self.shown_cpu(p))).color(pct_color(self.shown_cpu(p))),
                    ));
                    ui.end_row();
                }
            });
            cols[1].strong("Top 5 MEM");
            egui::Grid::new("top_mem").num_columns(3).striped(true).show(&mut cols[1], |ui| {
                for p in by_mem.iter().take(5) {
                    ui.label(p.pid.to_string());
                    ui.label(trunc_ellipsis(&p.cmd, 22));
                    ui.add(egui::Label::new(
                        egui::RichText::new(format!("{:.1}%", p.mem)).color(pct_color(p.mem)),
                    ));
                    ui.end_row();
                }
            });
        });

        ui.add_space(6.0);
        ui.separator();
        self.log_ui(ui, 8);
    }

    fn processes_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Filter:");
            let resp = ui.text_edit_singleline(&mut self.filter);
            if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                resp.surrender_focus();
                self.filter_focused = false;
            } else {
                self.filter_focused = resp.has_focus();
            }
            if ui.button("CPU").clicked() {
                self.set_sort(Sort::Cpu);
            }
            if ui.button("MEM").clicked() {
                self.set_sort(Sort::Mem);
            }
            if ui.button("PID").clicked() {
                self.set_sort(Sort::Pid);
            }
            if ui.button("NAME").clicked() {
                self.set_sort(Sort::Name);
            }
            if ui.button("Kill selected").clicked() {
                self.request_kill(15);
            }
            if ui.button("Kill -9").clicked() {
                self.request_kill(9);
            }
            if ui.button("Renice").clicked() {
                self.request_renice();
            }
        });

        ui.collapsing("CPU cores", |ui| {
            egui::Grid::new("rm_cores").num_columns(4).show(ui, |ui| {
                for (i, p) in self.snap.core_pct.iter().enumerate() {
                    ui.add(egui::ProgressBar::new(frac(*p))
                        .desired_width(110.0)
                        .desired_height(12.0)
                        .text(format!("C{} {:.1}%", i, p)));
                    if i % 4 == 3 {
                        ui.end_row();
                    }
                }
            });
        });
        ui.add_space(4.0);
        self.summary_bar(ui);
        ui.separator();

        let needle = self.filter.trim().to_lowercase();
        let snapshot_ref = &self.snap;
        let procs: Vec<(usize, ProcInfo)> = snapshot_ref
            .procs
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                needle.is_empty()
                    || p.cmd.to_lowercase().contains(&needle)
                    || p.user.to_lowercase().contains(&needle)
            })
            .map(|(i, p)| (i, p.clone()))
            .collect();
        if self.selected >= self.snap.procs.len() {
            self.selected = self.snap.procs.len().saturating_sub(1);
        }
        let selected_idx = self.selected;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rm_procs")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("PID");
                    ui.strong("User");
                    ui.strong("CPU%");
                    ui.strong("MEM%");
                    ui.strong("State");
                    ui.strong("Command");
                    ui.end_row();

                    for (idx, p) in &procs {
                        if ui.selectable_label(*idx == selected_idx, format!("{:>7}", p.pid)).clicked() {
                            self.selected = *idx;
                        }
                        ui.label(&p.user);
                        ui.add(egui::Label::new(
                            egui::RichText::new(format!("{:>6.1}", self.shown_cpu(p)))
                                .color(pct_color(self.shown_cpu(p))),
                        ));
                        ui.add(egui::Label::new(
                            egui::RichText::new(format!("{:>6.1}", p.mem)).color(pct_color(p.mem)),
                        ));
                        ui.add(egui::Label::new(
                            egui::RichText::new(p.state.to_string()).color(state_color(p.state)).strong(),
                        ));
                        let max_chars = (ui.available_width() / 7.0) as usize;
                        ui.add(
                            egui::Label::new(trunc_ellipsis(&p.cmd, max_chars.saturating_sub(1)))
                                .truncate(),
                        );
                        ui.end_row();
                    }
                });
        });
    }
}

impl eframe::App for RushManager {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Idle: repaint lebih jarang kalau pause / interval 2s.
        let repaint_ms = if self.refresh_secs == 0 { 1000 } else { 250 };
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));
        if self.refresh_secs > 0
            && self.last.elapsed() >= Duration::from_secs(self.refresh_secs)
        {
            self.refresh();
        }

        // Shortcut keyboard (tidak mengganggu kotak filter)
        let mut tog_log = false;
        let mut tog_view = false;
        let mut tog_irix = false;
        let mut do_sort: Option<Sort> = None;
        let mut do_kill = false;
        let mut do_kill9 = false;
        let mut do_renice = false;
        let mut open_log = false;
        let mut clear_filter = false;
        let mut quit = false;
        let typing = self.filter_focused || ctx.text_edit_focused();
        ui.input_mut(|inp| {
            if inp.key_pressed(egui::Key::Escape) && self.filter_focused { clear_filter = true; }
            if !typing {
                if inp.key_pressed(egui::Key::L) { tog_log = true; }
                if inp.key_pressed(egui::Key::V) { tog_view = true; }
                if inp.key_pressed(egui::Key::I) { tog_irix = true; }
                if inp.key_pressed(egui::Key::Q) { quit = true; }
                if inp.key_pressed(egui::Key::C) { do_sort = Some(Sort::Cpu); }
                if inp.key_pressed(egui::Key::M) { do_sort = Some(Sort::Mem); }
                if inp.key_pressed(egui::Key::P) { do_sort = Some(Sort::Pid); }
                if inp.key_pressed(egui::Key::N) { do_sort = Some(Sort::Name); }
                if inp.key_pressed(egui::Key::X) { do_kill = true; }
                if inp.key_pressed(egui::Key::K) { do_kill9 = true; }
                if inp.key_pressed(egui::Key::R) { do_renice = true; }
                if inp.key_pressed(egui::Key::Enter) && self.show_log { open_log = true; }
                if inp.key_pressed(egui::Key::Num1) { self.refresh_secs = 1; }
                if inp.key_pressed(egui::Key::Num2) { self.refresh_secs = 2; }
                if inp.key_pressed(egui::Key::Num0) { self.refresh_secs = 0; }
            }
        });
        if tog_log {
            self.show_log = !self.show_log;
            self.status = format!("System log {}", if self.show_log { "on" } else { "off" });
        }
        if tog_view {
            self.view = match self.view {
                View::Processes => View::Overview,
                View::Overview => View::Processes,
            };
            self.status = format!("View -> {:?}", self.view);
        }
        if tog_irix {
            self.solaris = !self.solaris;
            let div = if self.solaris { self.snap.ncpu.max(1) as f64 } else { 1.0 };
            sort_procs(&mut self.snap.procs, self.sort, self.snap.ncpu, self.solaris);
            self.status = format!(
                "CPU mode: {} (div {:.0})",
                if self.solaris { "Solaris" } else { "Irix" },
                div
            );
        }
        if let Some(s) = do_sort {
            self.set_sort(s);
        }
        if do_kill {
            self.request_kill(15);
        }
        if do_kill9 {
            self.request_kill(9);
        }
        if do_renice {
            self.request_renice();
        }
        if open_log {
            self.selected_log = Some(self.log.entries.len().saturating_sub(1));
        }
        if clear_filter {
            self.filter.clear();
            self.filter_focused = false;
            self.status = String::from("Filter cleared");
        }
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Header metrik
        egui::Panel::top("rm_header").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(
                    egui::RichText::new("RushManager")
                        .color(egui::Color32::from_rgb(120, 200, 255)),
                );
                ui.label(egui::RichText::new("3.0.0").weak());
                ui.separator();
                ui.label(format!("up {}", human_uptime(self.snap.uptime)));
                ui.separator();
                ui.label(format!(
                    "load {:.2} {:.2} {:.2}",
                    self.snap.load[0], self.snap.load[1], self.snap.load[2]
                ));
                ui.separator();
                ui.label(format!("{} cores", self.snap.ncpu));
                ui.separator();
                ui.label(format!(
                    "IO R {} W {} | NET ↓ {} ↑ {}",
                    fmt_rate(self.snap.io_read),
                    fmt_rate(self.snap.io_write),
                    fmt_rate(self.snap.net_rx),
                    fmt_rate(self.snap.net_tx)
                ));
            });
            ui.horizontal_wrapped(|ui| {
                if self.view == View::Processes {
                    ui.add(egui::ProgressBar::new(frac(self.snap.total_pct))
                        .desired_width(190.0)
                        .desired_height(13.0)
                        .text(format!("CPU {:.1}%", self.snap.total_pct)));
                    let used = self.snap.mem_total.saturating_sub(self.snap.mem_avail);
                    let pct = if self.snap.mem_total > 0 {
                        used as f64 / self.snap.mem_total as f64 * 100.0
                    } else { 0.0 };
                    ui.add(egui::ProgressBar::new(frac(pct))
                        .desired_width(240.0)
                        .desired_height(13.0)
                        .text(format!("MEM {} / {} ({:.1}%)", fmt_gib(used), fmt_gib(self.snap.mem_total), pct)));
                    if self.snap.swap_total > 0 {
                        let su = self.snap.swap_total.saturating_sub(self.snap.swap_free);
                        let sp = su as f64 / self.snap.swap_total as f64 * 100.0;
                        ui.add(egui::ProgressBar::new(frac(sp))
                            .desired_width(170.0)
                            .desired_height(13.0)
                            .text(format!("SWP {} / {} ({:.1}%)", fmt_gib(su), fmt_gib(self.snap.swap_total), sp)));
                    }
                    ui.separator();
                }
                if ui.button(if self.refresh_secs == 1 { "[1s*]" } else { "[1s]" }).clicked() {
                    self.refresh_secs = 1;
                }
                if ui.button(if self.refresh_secs == 2 { "[2s*]" } else { "[2s]" }).clicked() {
                    self.refresh_secs = 2;
                }
                if ui.button(if self.refresh_secs == 0 { "[||*]" } else { "[||]" }).clicked() {
                    self.refresh_secs = 0;
                }
                ui.separator();
                if ui.button("[X] Kill").clicked() {
                    self.request_kill(15);
                }
                if ui.button("[K] Kill-9").clicked() {
                    self.request_kill(9);
                }
                if ui.button("[R] Renice").clicked() {
                    self.request_renice();
                }
                ui.separator();
                if ui.button("[V] View").clicked() {
                    self.view = match self.view {
                        View::Processes => View::Overview,
                        View::Overview => View::Processes,
                    };
                }
                if ui.button("[L] Log").clicked() {
                    self.show_log = !self.show_log;
                }
                if ui.button("[I] CPU").clicked() {
                    self.solaris = !self.solaris;
                    sort_procs(&mut self.snap.procs, self.sort, self.snap.ncpu, self.solaris);
                }
            });
        });

        // Panel log: sisi kanan kalau lebar, strip bawah kalau sempit
        if self.show_log && self.view == View::Processes {
            if ui.max_rect().width() >= 1200.0 {
                egui::Panel::right("rm_log").show(ui, |ui| self.log_ui(ui, 8));
            } else {
                egui::Panel::bottom("rm_log").show(ui, |ui| self.log_ui(ui, 3));
            }
        }

        egui::CentralPanel::default().show(ui, |ui| {
            match self.view {
                View::Processes => self.processes_ui(ui),
                View::Overview => self.overview_ui(ui),
            }
        });

        egui::Panel::bottom("rm_footer").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(&self.status).weak());
                ui.separator();
                ui.label(format!("sort: {}", self.sort.label()));
                ui.separator();
                ui.label(format!(
                    "view: {:?} | cpu: {} | log: {} | tick: {}",
                    self.view,
                    if self.solaris { "Solaris" } else { "Irix" },
                    if self.show_log { "on" } else { "off" },
                    if self.refresh_secs == 0 { "pause" } else { "1s/2s" }
                ));
            });
        });

        if let Some((pid, sig)) = self.confirm_kill {
            let mut open = true;
            let name = if sig == 9 { "SIGKILL" } else { "SIGTERM" };
            egui::Window::new("Kill process")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(&ctx, |ui| {
                    ui.label(format!("Kirim {} ke PID {}?", name, pid));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.confirm_kill = None;
                        }
                        if ui.button(name).clicked() {
                            self.do_kill(pid, sig);
                        }
                    });
                });
            if !open {
                self.confirm_kill = None;
            }
        }

        if let Some(pid) = self.renice_pid {
            let mut open = true;
            egui::Window::new("Renice")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(&ctx, |ui| {
                    ui.label(format!("PID {} — nice value (-20..19)", pid));
                    ui.add(egui::Slider::new(&mut self.renice_value, -20..=19));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.renice_pid = None;
                        }
                        if ui.button("Apply").clicked() {
                            self.do_renice(pid, self.renice_value);
                        }
                    });
                });
            if !open {
                self.renice_pid = None;
            }
        }

        if let Some(idx) = self.selected_log {
            if let Some(entry) = self.log.entries.get(idx).cloned() {
                let mut open = true;
                let mut msg = entry.msg.clone();
                egui::Window::new(format!("Log detail — {}", entry.time))
                    .open(&mut open)
                    .collapsible(false)
                    .show(&ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(entry.level.label())
                                    .color(entry.level.color())
                                    .strong(),
                            );
                            ui.label(egui::RichText::new(&entry.time).weak());
                        });
                        ui.add_sized(
                            [520.0, 180.0],
                            egui::TextEdit::multiline(&mut msg).desired_rows(8),
                        );
                    });
                if !open {
                    self.selected_log = None;
                }
            } else {
                self.selected_log = None;
            }
        }
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RushManager 3.0.0")
            .with_inner_size([1280.0, 800.0])
            .with_decorations(false),
        ..Default::default()
    };
    eframe::run_native(
        "rushmanager",
        options,
        Box::new(|cc| Ok(Box::new(RushManager::new(cc)))),
    )
}
