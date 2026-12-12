use super::processes::truncate;
use super::{Cleanup, Finding, Reasons, Severity};
use crate::util;
use std::path::{Path, PathBuf};
use winreg::enums::*;
use winreg::RegKey;

const RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
];
const HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe"];

pub fn analyze() -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |loc: String, name: String, cmd: String, extra: Option<Severity>, clean: Option<Cleanup>, out: &mut Vec<Finding>| {
        if !seen.insert(format!("{loc}|{name}|{cmd}")) {
            return;
        }
        let (mut r, exe) = evaluate(&cmd);
        if let Some(s) = extra {
            r.add(s, "abnormal value for this system key");
        }
        if r.severity() < Severity::Medium {
            return;
        }
        let mut f = Finding::new(r.severity(), "persistence", format!("{name} @ {loc}"))
            .detail(format!("command: {}", truncate(&cmd, 300)));
        if let Some(e) = exe {
            f = f.path(e);
        }
        for t in r.texts() {
            f = f.detail(t);
        }
        if let Some(c) = clean {
            f = f.cleanup(c);
        }
        out.push(f);
    };

    for (hive, root) in hives() {
        for sub in RUN_KEYS {
            let Ok(k) = hive.open_subkey(sub) else { continue };
            for (name, _) in k.enum_values().flatten() {
                if let Ok(v) = k.get_value::<String, _>(&name) {
                    push(format!(r"{root}\{sub}"), name.clone(), v, None, Some(Cleanup::RunValue { root: root.clone(), sub: sub.to_string(), name }), &mut out);
                }
            }
        }
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(k) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon") {
        if let Ok(v) = k.get_value::<String, _>("Shell") {
            if v.trim().to_lowercase() != "explorer.exe" {
                push("Winlogon\\Shell".into(), "Shell".into(), v, Some(Severity::High), None, &mut out);
            }
        }
        if let Ok(v) = k.get_value::<String, _>("Userinit") {
            let l = v.trim().trim_end_matches(',').to_lowercase();
            if !l.ends_with("\\system32\\userinit.exe") {
                push("Winlogon\\Userinit".into(), "Userinit".into(), v, Some(Severity::High), None, &mut out);
            }
        }
    }
    for sub in [r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"] {
        if let Ok(k) = hklm.open_subkey(sub) {
            if let Ok(v) = k.get_value::<String, _>("AppInit_DLLs") {
                if !v.trim().is_empty() {
                    push("AppInit_DLLs".into(), "AppInit_DLLs".into(), v, Some(Severity::High), None, &mut out);
                }
            }
        }
    }
    if let Ok(k) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options") {
        for name in k.enum_keys().flatten() {
            if let Ok(sk) = k.open_subkey(&name) {
                if let Ok(v) = sk.get_value::<String, _>("Debugger") {
                    push(format!("IFEO\\{name}"), format!("Debugger for {name}"), v, Some(Severity::Medium), None, &mut out);
                }
            }
        }
    }
    if let Ok(k) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services") {
        for name in k.enum_keys().flatten() {
            let Ok(sk) = k.open_subkey(&name) else { continue };
            let ty: u32 = sk.get_value("Type").unwrap_or(0);
            if ty & 0x30 == 0 {
                continue;
            }
            if let Ok(v) = sk.get_value::<String, _>("ImagePath") {
                push(format!("service {name}"), name.clone(), v, None, None, &mut out);
            }
        }
    }

    let startup = format!(
        "$s=New-Object -ComObject WScript.Shell; Get-ChildItem -Force -Path '{}','{}' | Where-Object {{ $_.Name -ne 'desktop.ini' }} | ForEach-Object {{ if($_.Extension -eq '.lnk'){{ $l=$s.CreateShortcut($_.FullName); [pscustomobject]@{{F=$_.FullName;T=$l.TargetPath;A=$l.Arguments}} }} else {{ [pscustomobject]@{{F=$_.FullName;T=$_.FullName;A=''}} }} }} | ConvertTo-Json -Compress",
        util::env_path("APPDATA").unwrap_or_default().join(r"Microsoft\Windows\Start Menu\Programs\Startup").display(),
        util::env_path("ProgramData").unwrap_or_default().join(r"Microsoft\Windows\Start Menu\Programs\StartUp").display(),
    );
    for e in util::powershell_json(&startup).and_then(|v| v.as_array().cloned()).unwrap_or_default() {
        let f = util::json_str(&e, "F");
        let cmd = format!("\"{}\" {}", util::json_str(&e, "T"), util::json_str(&e, "A"));
        let name = Path::new(&f).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(f.clone());
        let lower = f.to_lowercase();
        let extra = if [".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".hta"].iter().any(|x| lower.ends_with(x)) {
            Some(Severity::Medium)
        } else {
            None
        };
        push("Startup folder".into(), name, cmd, extra, Some(Cleanup::File(PathBuf::from(&f))), &mut out);
    }

    out
}

fn hives() -> Vec<(RegKey, String)> {
    let mut v = vec![(RegKey::predef(HKEY_LOCAL_MACHINE), "HKLM".to_string())];
    let hku = RegKey::predef(HKEY_USERS);
    let mut any = false;
    for sid in hku.enum_keys().flatten() {
        if sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes") {
            if let Ok(k) = hku.open_subkey(&sid) {
                v.push((k, format!("HKU\\{sid}")));
                any = true;
            }
        }
    }
    if !any {
        v.push((RegKey::predef(HKEY_CURRENT_USER), "HKCU".to_string()));
    }
    v
}

pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) => {
                let var = &after[..b];
                match std::env::var(var) {
                    Ok(v) if !var.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn extract_exe(cmd: &str) -> Option<PathBuf> {
    let c = expand_env(cmd.trim());
    let c = c.trim_start_matches(r"\??\");
    if c.is_empty() {
        return None;
    }
    let raw = if let Some(stripped) = c.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("").to_string()
    } else {
        let toks: Vec<&str> = c.split(' ').collect();
        let mut acc = String::new();
        let mut found = None;
        for t in &toks {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(t);
            if Path::new(&acc).is_file() {
                found = Some(acc.clone());
                break;
            }
            if Path::new(&format!("{acc}.exe")).is_file() {
                found = Some(format!("{acc}.exe"));
                break;
            }
        }
        found.unwrap_or_else(|| toks[0].to_string())
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_lowercase();
    let p = if let Some(r) = lower.strip_prefix(r"\systemroot\") {
        util::windows_dir().join(r)
    } else if lower.starts_with(r"system32\") {
        util::windows_dir().join(raw)
    } else {
        PathBuf::from(raw)
    };
    if p.components().count() == 1 {
        let mut q = util::windows_dir().join("System32").join(&p);
        if q.extension().is_none() {
            q.set_extension("exe");
        }
        return Some(q);
    }
    Some(p)
}

pub fn evaluate(cmd: &str) -> (Reasons, Option<PathBuf>) {
    let iocs = util::iocs();
    let mut r = Reasons::new();
    let exe = extract_exe(cmd);
    let lc = expand_env(cmd).to_lowercase();

    if let Some(e) = &exe {
        if util::is_own_path(e) {
            return (Reasons::new(), exe);
        }
        let name = e.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let is_host = HOSTS.contains(&name.as_str());
        let bad: Vec<&String> = iocs.cmdline_bad.iter().filter(|b| lc.contains(b.as_str())).collect();
        if !bad.is_empty() {
            r.add(
                if is_host || bad.len() >= 2 { Severity::High } else { Severity::Medium },
                format!("suspicious command: {}", bad.iter().map(|s| s.trim()).collect::<Vec<_>>().join(" | ")),
            );
        }
        if is_host {
            for tok in lc.split(['"', ' ', ',']) {
                let t = tok.trim();
                if t.len() > 3 && t.contains('\\') && util::in_risky_location(Path::new(t)) {
                    r.add(Severity::Medium, format!("{name} launches file from user folder: {t}"));
                    break;
                }
            }
        }
        if let Some(m) = util::family_in(&lc) {
            r.add(Severity::High, format!("matches malware family name '{m}'"));
        }
        if e.is_file() {
            if util::in_risky_location(e) && !util::is_signed(e) {
                let l = util::lower(e);
                let ext = e.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                let sev = if l.contains("\\temp\\") || l.contains("\\users\\public\\") || l.contains("\\downloads\\") {
                    Severity::High
                } else if iocs.script_exts.contains(&ext) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                r.add(sev, "autostarts unsigned file from user-writable folder");
                for (sev, why) in super::pe::exe_findings(e) {
                    r.add(sev, why);
                }
            }
        } else if util::in_risky_location(e) {
            r.add(Severity::Low, format!("target missing: {}", e.display()));
        }
    }
    for a in arg_paths(&expand_env(cmd)) {
        if exe.as_ref().is_some_and(|e| util::lower(e) == util::lower(&a)) || !a.is_file() || util::is_own_path(&a) || !util::in_risky_location(&a) {
            continue;
        }
        let ext = a.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
        if iocs.script_exts.contains(&ext) {
            match super::files::script_verdict(&a, 2) {
                Some((sev, why)) => r.add(sev, format!("argument file {}: {why}", a.display())),
                None => r.add(Severity::Low, format!("runs script {}", a.display())),
            }
        } else if iocs.exe_exts.contains(&ext) {
            let found = super::pe::exe_findings(&a);
            if found.is_empty() {
                if !util::is_signed(&a) {
                    r.add(Severity::Medium, format!("runs unsigned {} from user folder", a.display()));
                }
            } else {
                for (sev, why) in found {
                    r.add(sev, format!("argument file {}: {why}", a.display()));
                }
            }
        }
    }
    (r, exe)
}

pub fn arg_paths(cmd: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    for (i, seg) in cmd.split('"').enumerate() {
        if i % 2 == 1 {
            parts.push(seg.to_string());
        } else {
            parts.extend(seg.split_whitespace().map(String::from));
        }
    }
    for p in parts {
        let t = p.trim_matches(|c: char| c == '\'' || c == ',' || c == ';' || c.is_whitespace());
        let t = t.split_once('=').map(|(_, v)| v).filter(|v| v.contains(":\\")).unwrap_or(t);
        if t.len() > 3 && (t.contains(":\\") || t.starts_with("\\\\")) {
            let pb = PathBuf::from(t);
            if !out.contains(&pb) {
                out.push(pb);
            }
        }
    }
    out
}
