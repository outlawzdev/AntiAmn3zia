pub mod dns;
pub mod eventlogs;
pub mod files;
pub mod network;
pub mod pe;
pub mod persistence;
pub mod processes;
pub mod report;
pub mod signatures;
pub mod tasks;

use crate::ui;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Self {
        match s {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }

    pub fn bump(self) -> Self {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            _ => Severity::Critical,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum Cleanup {
    RunValue { root: String, sub: String, name: String },
    Task(String),
    File(PathBuf),
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub sev: Severity,
    pub module: &'static str,
    pub title: String,
    pub details: Vec<String>,
    pub path: Option<PathBuf>,
    pub pid: Option<u32>,
    pub cleanup: Option<Cleanup>,
}

impl Finding {
    pub fn new(sev: Severity, module: &'static str, title: impl Into<String>) -> Self {
        Finding { sev, module, title: title.into(), details: Vec::new(), path: None, pid: None, cleanup: None }
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.details.push(d.into());
        self
    }

    pub fn path(mut self, p: impl Into<PathBuf>) -> Self {
        self.path = Some(p.into());
        self
    }

    pub fn pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }

    pub fn cleanup(mut self, c: Cleanup) -> Self {
        self.cleanup = Some(c);
        self
    }

    pub fn target_name(&self) -> String {
        if let Some(p) = &self.path {
            if let Some(n) = p.file_name() {
                return n.to_string_lossy().into_owned();
            }
        }
        self.title.split(" (pid").next().unwrap_or(&self.title).to_string()
    }
}

pub struct Reasons {
    items: Vec<(Severity, String)>,
}

impl Reasons {
    pub fn new() -> Self {
        Reasons { items: Vec::new() }
    }

    pub fn add(&mut self, s: Severity, r: impl Into<String>) {
        self.items.push((s, r.into()));
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn severity(&self) -> Severity {
        let max = self.items.iter().map(|x| x.0).max().unwrap_or(Severity::Info);
        let strong = self.items.iter().filter(|x| x.0 >= Severity::Medium).count();
        if strong >= 3 && max < Severity::Critical {
            max.bump()
        } else {
            max
        }
    }

    pub fn texts(&self) -> Vec<String> {
        let mut v = self.items.clone();
        v.sort_by(|a, b| b.0.cmp(&a.0));
        v.into_iter().map(|(s, t)| format!("[{}] {}", s.label(), t)).collect()
    }
}

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cmd: String,
    pub parent: Option<u32>,
}

pub fn snapshot() -> HashMap<u32, ProcInfo> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing()
            .with_exe(sysinfo::UpdateKind::Always)
            .with_cmd(sysinfo::UpdateKind::Always),
    );
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            let cmd = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            (
                pid.as_u32(),
                ProcInfo {
                    pid: pid.as_u32(),
                    name: p.name().to_string_lossy().to_lowercase(),
                    exe: p.exe().map(|e| e.to_path_buf()),
                    cmd,
                    parent: p.parent().map(|x| x.as_u32()),
                },
            )
        })
        .collect()
}

pub fn run(interactive: bool) {
    let start = Instant::now();
    if !crate::util::is_admin() {
        ui::warn("not elevated: some processes, logs and Defender settings will be hidden");
    }
    let mut all: Vec<Finding> = Vec::new();

    ui::step("processes + live network connections");
    let procs = snapshot();
    let conns = network::tcp_connections();
    let dns_cache = dns::cache();
    let f = processes::analyze(&procs, &conns, &dns_cache);
    ui::ok(&format!("{} processes, {} connections, {} findings", procs.len(), conns.len(), f.len()));
    all.extend(f);

    ui::step("DNS cache (possible C2 / exfil domains)");
    let f = dns::analyze(&dns_cache);
    ui::ok(&format!("{} cached names, {} findings", dns_cache.names.len(), f.len()));
    all.extend(f);

    ui::step("persistence (Run keys, startup folder, services, Winlogon, IFEO)");
    let f = persistence::analyze();
    ui::ok(&format!("{} findings", f.len()));
    all.extend(f);

    ui::step("task scheduler (XML, hidden tasks, files in arguments)");
    let f = tasks::analyze();
    ui::ok(&format!("{} findings", f.len()));
    all.extend(f);

    ui::step("event logs (Defender, PowerShell, services, Sysmon, firewall, hosts)");
    let f = eventlogs::analyze();
    ui::ok(&format!("{} findings", f.len()));
    all.extend(f);

    ui::step("file system (all fixed drives)");
    let f = files::analyze();
    ui::ok(&format!("{} findings", f.len()));
    all.extend(f);

    all.sort_by(|a, b| b.sev.cmp(&a.sev));
    report::print(&all, start.elapsed());
    report::save(&all);
    if std::env::args().any(|a| a == "--dry") {
        return;
    }
    if let Some(t) = report::remediate(&all) {
        if !interactive {
            let _ = t.join();
        }
    }
}
