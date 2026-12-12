use super::{Cleanup, Finding, Severity};
use crate::{ui, util};
use colored::Colorize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::os::windows::process::CommandExt;
use std::time::Duration;

fn tag(s: Severity) -> colored::ColoredString {
    let t = format!("[{}]", s.label());
    match s {
        Severity::Critical => t.on_red().white().bold(),
        Severity::High => t.red().bold(),
        Severity::Medium => t.yellow().bold(),
        Severity::Low => t.cyan(),
        Severity::Info => t.bright_black(),
    }
}

pub fn print(all: &[Finding], took: Duration) {
    println!("\n{}", "================ REPORT by github.com/antiamn3zia ================".bright_magenta().bold());
    if all.is_empty() {
        ui::ok("nothing suspicious found");
    }
    for f in all {
        println!("\n{} {} {}", tag(f.sev), format!("({})", f.module).bright_black(), f.title.bold());
        for d in f.details.iter().filter(|d| !d.is_empty()) {
            println!("      {d}");
        }
    }
    let c = |s: Severity| all.iter().filter(|f| f.sev == s).count();
    println!(
        "\n  critical: {}  high: {}  medium: {}  low: {}   ({:.0}s)",
        c(Severity::Critical).to_string().red().bold(),
        c(Severity::High).to_string().red(),
        c(Severity::Medium).to_string().yellow(),
        c(Severity::Low),
        took.as_secs_f64()
    );
    if c(Severity::Critical) + c(Severity::High) > 0 {
        ui::warn("high findings: assume passwords/cookies/Telegram sessions are stolen -");
        ui::warn("terminate sessions (Telegram > Devices), change passwords and 2FA from a clean device, move crypto to a new wallet");
    }
}

pub fn save(all: &[Finding]) {
    let dir = dirs::desktop_dir().unwrap_or_else(util::home_dir);
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let mut txt = String::new();
    let _ = writeln!(txt, "AntiAmn3zia scan report {}\n", chrono::Local::now().to_rfc2822());
    for f in all {
        let _ = writeln!(txt, "[{}] ({}) {}", f.sev.label(), f.module, f.title);
        for d in f.details.iter().filter(|d| !d.is_empty()) {
            let _ = writeln!(txt, "    {d}");
        }
        txt.push('\n');
    }
    let tp = dir.join(format!("AntiAmn3zia_report_{stamp}.txt"));
    let jp = dir.join(format!("AntiAmn3zia_report_{stamp}.json"));
    let ok1 = std::fs::write(&tp, txt).is_ok();
    let ok2 = serde_json::to_string_pretty(all).ok().map(|s| std::fs::write(&jp, s).is_ok()).unwrap_or(false);
    if ok1 && ok2 {
        ui::ok(&format!("report saved: {}", tp.display()));
    } else {
        ui::err("could not save report");
    }
}

pub fn remediate(all: &[Finding]) -> Option<std::thread::JoinHandle<()>> {
    let targets: Vec<&Finding> = all
        .iter()
        .filter(|f| f.sev >= Severity::High)
        .filter(|f| f.pid.is_some() || f.cleanup.is_some() || f.path.as_ref().is_some_and(|p| p.is_file() && !util::trusted_location(p) && !util::is_own_path(p)))
        .collect();
    if targets.is_empty() {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    for f in &targets {
        let n = f.target_name();
        if !names.contains(&n) {
            names.push(n);
        }
    }
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let more = if names.len() > 3 { format!(" (+{} more)", names.len() - 3) } else { String::new() };
    let toast = ui::alarm(&format!("{shown}{more}"), "removing...");
    println!("\n{} {}", " Amn3zia Alarm ! ".on_red().white().bold(), format!("Malware found - {shown}{more}").red().bold());

    let mut done: BTreeSet<String> = BTreeSet::new();
    for f in targets {
        println!("\n  {} {} {}", tag(f.sev), f.target_name().bold(), format!("({})", f.module).bright_black());
        for d in f.details.iter().filter(|d| d.starts_with('[')) {
            println!("      {} {}", "reason:".yellow(), d);
        }
        let mut pids: Vec<u32> = f.pid.into_iter().collect();
        if let Some(p) = &f.path {
            if !util::trusted_location(p) {
                pids.extend(util::pids_by_exe(p));
            }
        }
        pids.sort_unstable();
        pids.dedup();
        for pid in pids {
            if pid == std::process::id() {
                continue;
            }
            if util::kill_pid(pid) {
                ui::ok(&format!("killed pid {pid}"));
            } else {
                ui::err(&format!("cannot kill pid {pid}"));
            }
        }
        if let Some(c) = &f.cleanup {
            match remove_autostart(c) {
                Ok(m) => ui::ok(&m),
                Err(e) => ui::err(&e),
            }
        }
        if let Some(p) = &f.path {
            if !p.is_file() || util::trusted_location(p) || util::is_own_path(p) || !done.insert(util::lower(p)) {
                continue;
            }
            std::thread::sleep(Duration::from_millis(300));
            match util::quarantine_file(p, &f.title) {
                Ok(q) => ui::ok(&format!("removed {} -> {}", p.display(), q.display())),
                Err(e) => ui::err(&format!("cannot remove {}: {e}", p.display())),
            }
        }
    }
    Some(toast)
}

fn remove_autostart(c: &Cleanup) -> Result<String, String> {
    use winreg::enums::*;
    use winreg::RegKey;
    match c {
        Cleanup::RunValue { root, sub, name } => {
            let (hive, path) = if root == "HKLM" {
                (RegKey::predef(HKEY_LOCAL_MACHINE), sub.clone())
            } else if let Some(sid) = root.strip_prefix("HKU\\") {
                (RegKey::predef(HKEY_USERS), format!("{sid}\\{sub}"))
            } else {
                (RegKey::predef(HKEY_CURRENT_USER), sub.clone())
            };
            hive.open_subkey_with_flags(&path, KEY_SET_VALUE)
                .and_then(|k| k.delete_value(name))
                .map(|_| format!("autostart entry '{name}' deleted"))
                .map_err(|e| format!("cannot delete autostart '{name}': {e}"))
        }
        Cleanup::Task(t) => {
            let out = std::process::Command::new("schtasks.exe")
                .args(["/Delete", "/TN", t, "/F"])
                .creation_flags(util::CREATE_NO_WINDOW)
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok(format!("scheduled task '{t}' deleted"))
            } else {
                super::tasks::force_delete(t).map(|_| format!("hidden task '{t}' deleted (xml + TaskCache)"))
            }
        }
        Cleanup::File(p) => util::quarantine_file(p, "autostart file")
            .map(|_| format!("startup file {} removed", p.display()))
            .map_err(|e| format!("cannot remove {}: {e}", p.display())),
    }
}
