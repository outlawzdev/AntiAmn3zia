use super::persistence::evaluate;
use super::processes::truncate;
use super::{Cleanup, Finding, Severity};
use crate::util;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use winreg::enums::*;
use winreg::RegKey;

const TREE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
const IMPERSONATE: &[&str] = &["microsoft", "windows", "update", "onedrive", "edge", "google", "chrome", "defender", "nvidia", "intel", "realtek", "adobe", "system", "security", "svchost", "runtime"];
const TRIGGERS: &[(&str, &str)] = &[
    ("<LogonTrigger", "logon"),
    ("<BootTrigger", "boot"),
    ("<TimeTrigger", "time"),
    ("<CalendarTrigger", "schedule"),
    ("<IdleTrigger", "idle"),
    ("<SessionStateChangeTrigger", "session/unlock"),
    ("<EventTrigger", "event"),
    ("<RegistrationTrigger", "on registration"),
];

pub fn tasks_dir() -> PathBuf {
    util::windows_dir().join("System32").join("Tasks")
}

struct Task {
    name: String,
    xml_path: PathBuf,
    actions: Vec<(String, String)>,
    hidden_flag: bool,
    enabled: bool,
    triggers: Vec<String>,
    interval_min: Option<u64>,
    author: String,
}

fn decode(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let w: Vec<u16> = b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    } else if b.len() >= 3 && b[0..3] == [0xEF, 0xBB, 0xBF] {
        String::from_utf8_lossy(&b[3..]).into_owned()
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").trim().to_string()
}

fn tags<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(a) = rest.find(&open) {
        let after = &rest[a + open.len()..];
        if !after.starts_with('>') && !after.starts_with(' ') {
            rest = after;
            continue;
        }
        let Some(gt) = after.find('>') else { break };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let body = &after[gt + 1..];
        let Some(b) = body.find(&close) else { break };
        out.push(&body[..b]);
        rest = &body[b + close.len()..];
    }
    out
}

fn first(xml: &str, tag: &str) -> String {
    tags(xml, tag).first().map(|s| unescape(s)).unwrap_or_default()
}

fn iso_minutes(s: &str) -> Option<u64> {
    let s = s.trim().strip_prefix('P')?;
    let (days, time) = match s.split_once('T') {
        Some((d, t)) => (d, t),
        None => (s, ""),
    };
    let mut total = 0u64;
    let mut num = String::new();
    for c in days.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else if c == 'D' {
            total += num.parse::<u64>().ok()? * 1440;
            num.clear();
        }
    }
    for c in time.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else {
            let v = num.parse::<u64>().ok()?;
            num.clear();
            match c {
                'H' => total += v * 60,
                'M' => total += v,
                'S' => total += v / 60,
                _ => {}
            }
        }
    }
    Some(total.max(1))
}

fn parse_task(name: String, xml_path: PathBuf, xml: &str) -> Task {
    let actions = tags(xml, "Exec").into_iter().map(|e| (first(e, "Command"), first(e, "Arguments"))).collect();
    let settings = tags(xml, "Settings").first().copied().unwrap_or("");
    let hidden_flag = first(settings, "Hidden").eq_ignore_ascii_case("true");
    let enabled = !first(settings, "Enabled").eq_ignore_ascii_case("false");
    let triggers = TRIGGERS.iter().filter(|(t, _)| xml.contains(t)).map(|(_, n)| n.to_string()).collect();
    let interval_min = tags(xml, "Repetition").iter().filter_map(|r| iso_minutes(&first(r, "Interval"))).min();
    Task { name, xml_path, actions, hidden_flag, enabled, triggers, interval_min, author: first(xml, "Author") }
}

fn visible_names() -> Option<HashSet<String>> {
    let v = util::powershell_json("Get-ScheduledTask | ForEach-Object { [pscustomobject]@{N=($_.TaskPath+$_.TaskName)} } | ConvertTo-Json -Compress")?;
    Some(v.as_array()?.iter().map(|e| util::json_str(e, "N").to_lowercase()).collect())
}

fn sd_missing() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(TREE) else { return out };
    walk_tree(&root, String::new(), &mut out, 0);
    out
}

fn walk_tree(k: &RegKey, path: String, out: &mut Vec<String>, depth: u32) {
    if depth > 12 {
        return;
    }
    for name in k.enum_keys().flatten() {
        let Ok(sk) = k.open_subkey(&name) else { continue };
        let p = format!("{path}\\{name}");
        let has_id = sk.get_raw_value("Id").is_ok();
        if has_id && sk.get_raw_value("SD").is_err() {
            out.push(p.clone());
        }
        walk_tree(&sk, p, out, depth + 1);
    }
}

fn collect() -> Vec<Task> {
    let dir = tasks_dir();
    let mut out = Vec::new();
    for e in WalkDir::new(&dir).into_iter().flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let Ok(b) = std::fs::read(e.path()) else { continue };
        let rel = e.path().strip_prefix(&dir).map(|r| format!("\\{}", r.display())).unwrap_or_default();
        out.push(parse_task(rel, e.path().to_path_buf(), &decode(&b)));
    }
    if out.is_empty() {
        let script = "Get-ScheduledTask | ForEach-Object { [pscustomobject]@{N=($_.TaskPath+$_.TaskName); X=(Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath)} } | ConvertTo-Json -Compress";
        for e in util::powershell_json(script).and_then(|v| v.as_array().cloned()).unwrap_or_default() {
            out.push(parse_task(util::json_str(&e, "N"), PathBuf::new(), &util::json_str(&e, "X")));
        }
    }
    out
}

pub fn analyze() -> Vec<Finding> {
    let tasks = collect();
    let visible = visible_names();
    let no_sd: HashSet<String> = sd_missing().into_iter().map(|s| s.to_lowercase()).collect();
    let mut out = Vec::new();

    for t in &tasks {
        let lname = t.name.to_lowercase();
        let mut best: Option<(super::Reasons, Option<PathBuf>, String)> = None;
        for (cmd, args) in &t.actions {
            let full = format!("\"{}\" {args}", cmd.trim_matches('"'));
            let (r, exe) = evaluate(&full);
            if best.as_ref().map_or(true, |b| r.severity() > b.0.severity()) {
                best = Some((r, exe, full));
            }
        }
        let (mut r, exe, full) = best.unwrap_or_else(|| (super::Reasons::new(), None, String::from("(no exec action)")));
        let target_risky = exe.as_deref().is_some_and(|e| !util::trusted_location(e)) || super::persistence::arg_paths(&super::persistence::expand_env(&full)).iter().any(|a| util::in_risky_location(a));
        if exe.as_deref().is_some_and(util::is_own_path) {
            continue;
        }
        let target_signed = exe.as_deref().is_some_and(|e| e.is_file() && util::is_signed(e));
        let target_risky = target_risky && !target_signed;

        if no_sd.contains(&lname) {
            r.add(Severity::High, "task hidden from Task Scheduler (security descriptor removed - Tarrask technique)");
        } else if util::is_admin() && !t.xml_path.as_os_str().is_empty() && visible.as_ref().is_some_and(|v| !v.contains(&lname)) {
            r.add(Severity::High, "task exists on disk but is not visible in Task Scheduler");
        }
        if t.hidden_flag && target_risky {
            r.add(Severity::Medium, "task marked Hidden");
        }
        if let Some(m) = t.interval_min {
            if m <= 15 && target_risky {
                r.add(Severity::Medium, format!("re-runs every {m} min (watchdog for malware)"));
            }
        }
        let short = lname.rsplit('\\').next().unwrap_or(&lname);
        if target_risky && IMPERSONATE.iter().any(|w| short.contains(w)) {
            r.add(Severity::Medium, "name imitates a system/updater task but runs from user folder");
        }
        if target_risky && util::family_in(short).is_some() {
            r.add(Severity::High, "task name matches malware family");
        }

        if r.severity() < Severity::Medium {
            continue;
        }
        let mut f = Finding::new(r.severity(), "task", format!("scheduled task {}", t.name))
            .detail(format!("command: {}", truncate(&full, 300)))
            .detail(format!(
                "triggers: {}{}{}",
                if t.triggers.is_empty() { "-".to_string() } else { t.triggers.join(", ") },
                t.interval_min.map(|m| format!(", repeat {m} min")).unwrap_or_default(),
                if t.enabled { "" } else { " (disabled)" }
            ))
            .cleanup(Cleanup::Task(t.name.clone()));
        if !t.author.is_empty() {
            f = f.detail(format!("author: {}", t.author));
        }
        if !t.xml_path.as_os_str().is_empty() {
            f = f.detail(format!("xml: {}", t.xml_path.display()));
        }
        if let Some(e) = exe {
            if !util::trusted_location(&e) {
                f = f.path(e);
            }
        }
        for x in r.texts() {
            f = f.detail(x);
        }
        out.push(f);
    }
    out
}

pub fn force_delete(name: &str) -> Result<(), String> {
    let rel = name.trim_start_matches('\\');
    let xml = tasks_dir().join(rel);
    let file_ok = !xml.exists() || std::fs::remove_file(&xml).is_ok();
    let reg_ok = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(TREE, KEY_ALL_ACCESS)
        .and_then(|k| k.delete_subkey_all(rel))
        .is_ok();
    if file_ok || reg_ok {
        Ok(())
    } else {
        Err(format!("cannot remove hidden task {}", Path::new(name).display()))
    }
}
