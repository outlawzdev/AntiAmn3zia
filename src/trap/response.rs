use crate::scan::processes::{describe_pid, truncate};
use crate::scan::network;
use crate::util;
use colored::Colorize;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Ignore,
    Alert,
    Kill,
    KillQuarantine,
}

pub struct Responder {
    seen: Mutex<HashMap<u32, Instant>>,
    console: bool,
}

impl Responder {
    pub fn new(console: bool) -> Self {
        Responder { seen: Mutex::new(HashMap::new()), console }
    }

    pub fn handle(&self, pid: u32, file: String) {
        {
            let mut s = self.seen.lock().unwrap();
            if s.get(&pid).is_some_and(|t| t.elapsed() < Duration::from_secs(15)) {
                return;
            }
            s.insert(pid, Instant::now());
        }

        let conns: Vec<String> = network::tcp_connections()
            .into_iter()
            .filter(|c| c.pid == pid && network::is_public(&c.remote))
            .map(|c| format!("{}:{} {}", c.remote, c.remote_port, c.state_name()))
            .collect();

        let info = describe_pid(pid);
        let (name, exe, cmd, parent) = match info {
            Some(i) => i,
            None => (String::from("?"), None, String::new(), None),
        };
        if exe.as_deref().is_some_and(util::is_own_path) {
            return;
        }

        let action = decide(&name, exe.as_deref());
        if action == Action::Ignore {
            self.log(pid, &name, exe.as_deref(), None, &cmd, &file, &conns, "ignored (trusted system program)", None);
            return;
        }

        let where_ = exe.as_deref().map(|e| e.display().to_string()).unwrap_or_else(|| "?".into());
        let what = if action == Action::Alert { "signed program - check it manually" } else { "removing..." };
        crate::ui::alarm(&format!("{name} (pid {pid})"), &format!("{where_}\n{what}"));

        let mut result = Vec::new();
        let mut qpath = None;
        let sha;
        if matches!(action, Action::Kill | Action::KillQuarantine) {
            result.push(if util::kill_pid(pid) { "killed".to_string() } else { "kill failed".to_string() });
            sha = exe.as_deref().and_then(util::sha256_file);
            if action == Action::KillQuarantine {
                if let Some(e) = exe.as_deref() {
                    std::thread::sleep(Duration::from_millis(400));
                    match util::quarantine_file(e, &format!("touched decoy {file}")) {
                        Ok(q) => {
                            result.push("exe quarantined".into());
                            qpath = Some(q.to_string_lossy().into_owned());
                        }
                        Err(err) => result.push(format!("quarantine failed: {err}")),
                    }
                }
            }
            if let Some(pp) = parent {
                if let Some((pname, Some(pexe), _, _)) = describe_pid(pp) {
                    if util::in_risky_location(&pexe) && !util::is_signed(&pexe) && !util::is_own_path(&pexe) {
                        if util::kill_pid(pp) {
                            result.push(format!("parent {pname} ({pp}) killed"));
                        }
                        if let Ok(q) = util::quarantine_file(&pexe, "parent of decoy reader") {
                            result.push(format!("parent exe quarantined -> {}", q.display()));
                        }
                    }
                }
            }
        } else {
            sha = exe.as_deref().and_then(util::sha256_file);
            result.push("alert only (signed program)".into());
        }
        let res = result.join(", ");
        self.log(pid, &name, exe.as_deref(), sha, &cmd, &file, &conns, &res, qpath.as_deref());

    }

    #[allow(clippy::too_many_arguments)]
    fn log(&self, pid: u32, name: &str, exe: Option<&Path>, sha: Option<String>, cmd: &str, file: &str, conns: &[String], result: &str, q: Option<&str>) {
        let rec = serde_json::json!({
            "time": chrono::Local::now().to_rfc3339(),
            "pid": pid,
            "name": name,
            "exe": exe.map(|e| e.to_string_lossy().into_owned()),
            "sha256": sha,
            "cmd": cmd,
            "decoy": file,
            "connections": conns,
            "result": result,
            "quarantine": q,
        });
        crate::config::ensure_home();
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(log_path()) {
            let _ = writeln!(f, "{rec}");
        }
        if self.console {
            let t = chrono::Local::now().format("%H:%M:%S");
            let line = format!("{t} {name} (pid {pid}) -> {} | {result}", truncate(file, 90));
            if result.starts_with("ignored") {
                println!("  {}", line.bright_black());
            } else {
                println!("  {} {}", "[TRAP]".on_red().white().bold(), line.red().bold());
                if let Some(e) = exe {
                    println!("         {}", e.display());
                }
                if !conns.is_empty() {
                    println!("         net: {}", conns.join(", "));
                }
            }
        }
    }
}

pub fn log_path() -> std::path::PathBuf {
    util::home_dir().join("trap_log.jsonl")
}

fn decide(name: &str, exe: Option<&Path>) -> Action {
    let iocs = util::iocs();
    if iocs.hollow_targets.iter().any(|h| h == name) {
        return Action::Kill;
    }
    let Some(e) = exe else { return Action::Alert };
    if util::trusted_location(e) {
        return Action::Ignore;
    }
    if e.is_file() && util::is_signed(e) {
        return Action::Alert;
    }
    Action::KillQuarantine
}
