use super::dns::DnsCache;
use super::network::Conn;
use super::{Finding, ProcInfo, Reasons, Severity};
use crate::util;
use std::collections::HashMap;
use std::path::Path;

const SCRIPT_HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe"];
const HOLLOW_CORE: &[&str] = &[
    "regasm.exe", "regsvcs.exe", "applaunch.exe", "installutil.exe", "msbuild.exe", "aspnet_compiler.exe", "caspol.exe",
    "addinprocess.exe", "addinprocess32.exe", "vbc.exe", "cvtres.exe", "jsc.exe", "ilasm.exe", "aspnet_regbrowsers.exe",
];

pub fn analyze(procs: &HashMap<u32, ProcInfo>, conns: &[Conn], dns: &DnsCache) -> Vec<Finding> {
    let iocs = util::iocs();
    let me = std::process::id();
    let mut by_pid: HashMap<u32, Vec<&Conn>> = HashMap::new();
    for c in conns {
        by_pid.entry(c.pid).or_default().push(c);
    }

    let mut out = Vec::new();
    for p in procs.values() {
        if p.pid == me || p.pid <= 4 {
            continue;
        }
        let Some(exe) = p.exe.as_deref().filter(|e| e.is_absolute()) else { continue };
        if util::is_own_path(exe) {
            continue;
        }
        let mut r = Reasons::new();
        let trusted = util::trusted_location(exe);
        let risky = util::in_risky_location(exe);
        let exists = exe.exists();
        let signed = exists && !trusted && util::is_signed(exe);
        let cmd_l = p.cmd.to_lowercase();
        let parent = p.parent.and_then(|pp| procs.get(&pp));

        if !exists {
            r.add(if risky { Severity::High } else { Severity::Medium }, "image file deleted from disk while running (self-delete)");
        }
        if iocs.system_names.iter().any(|n| n == &p.name) && !trusted {
            r.add(Severity::High, format!("system process name '{}' running outside Windows dir", p.name));
        }
        if let Some(m) = util::family_in(&p.name).or_else(|| util::family_in(&util::lower(exe))) {
            r.add(Severity::High, format!("name matches known malware family '{m}'"));
        }
        if risky && exists && !signed {
            let temp_like = ["\\temp\\", "\\downloads\\", "\\users\\public\\", "\\appdata\\locallow\\", "\\windows\\temp\\"];
            let l = util::lower(exe);
            if temp_like.iter().any(|t| l.contains(t)) {
                r.add(Severity::Medium, "unsigned executable running from Temp/Downloads/Public");
            } else {
                r.add(Severity::Low, "unsigned executable running from user-writable folder");
            }
            for (sev, why) in super::pe::exe_findings(exe) {
                r.add(sev, why);
            }
        }
        let bad: Vec<&String> = iocs.cmdline_bad.iter().filter(|b| cmd_l.contains(b.as_str())).collect();
        if !bad.is_empty() && (SCRIPT_HOSTS.contains(&p.name.as_str()) || bad.len() >= 2) {
            r.add(
                if bad.len() >= 2 { Severity::High } else { Severity::Medium },
                format!("suspicious command line: {}", bad.iter().map(|s| s.trim()).collect::<Vec<_>>().join(" | ")),
            );
        }
        if HOLLOW_CORE.contains(&p.name.as_str()) {
            let from_user = parent
                .and_then(|pp| pp.exe.as_deref())
                .is_some_and(|pe| util::in_risky_location(pe) || SCRIPT_HOSTS.iter().any(|h| util::lower(pe).ends_with(h)));
            let net = by_pid.get(&p.pid).is_some_and(|v| v.iter().any(|c| c.is_outbound_active()));
            if net || from_user {
                r.add(
                    if net { Severity::High } else { Severity::Medium },
                    format!("{} (common process-hollowing host for RedLine/AgentTesla/Remcos) {}", p.name, if net { "has internet connections" } else { "started from user folder/script" }),
                );
            }
        }
        if let Some(pp) = parent {
            if SCRIPT_HOSTS.contains(&pp.name.as_str()) && risky && !signed && exists {
                r.add(Severity::Medium, format!("started by script host {}", pp.name));
            }
        }

        let allowed = iocs.allowed_net_procs.iter().any(|a| a == &p.name) && (trusted || signed);
        for c in by_pid.get(&p.pid).map(|v| v.as_slice()).unwrap_or(&[]) {
            if !c.is_outbound_active() {
                continue;
            }
            let domains = dns.domains_for(&c.remote);
            let dtxt = if domains.is_empty() { String::new() } else { format!(" ({})", domains.join(", ")) };
            if !allowed {
                if let Some(d) = domains.iter().find_map(|n| util::match_c2(n)) {
                    r.add(Severity::parse(&d.sev), format!("connected to {}:{}{} - {}", c.remote, c.remote_port, dtxt, d.why));
                }
            }
            if iocs.rat_ports.contains(&c.remote_port) && !(trusted || signed) {
                r.add(Severity::High, format!("connection to RAT-typical port {}:{}{}", c.remote, c.remote_port, dtxt));
            } else if risky && !signed {
                r.add(Severity::Medium, format!("unsigned user-folder program talks to internet: {}:{}{}", c.remote, c.remote_port, dtxt));
            }
        }

        if r.is_empty() || (r.severity() <= Severity::Low && !risky) {
            continue;
        }
        if r.severity() == Severity::Low {
            continue;
        }
        let mut f = Finding::new(r.severity(), "process", format!("{} (pid {})", p.name, p.pid)).pid(p.pid).path(exe);
        f = f.detail(format!("path: {}", exe.display()));
        if !p.cmd.is_empty() {
            f = f.detail(format!("cmd: {}", truncate(&p.cmd, 300)));
        }
        if let Some(pp) = parent {
            f = f.detail(format!("parent: {} (pid {})", pp.name, pp.pid));
        }
        for t in r.texts() {
            f = f.detail(t);
        }
        out.push(f);
    }
    out
}

pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "..."
    }
}

pub fn describe_pid(pid: u32) -> Option<(String, Option<std::path::PathBuf>, String, Option<u32>)> {
    let mut sys = sysinfo::System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[spid]),
        true,
        sysinfo::ProcessRefreshKind::nothing()
            .with_exe(sysinfo::UpdateKind::Always)
            .with_cmd(sysinfo::UpdateKind::Always),
    );
    let p = sys.process(spid)?;
    let cmd = p.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ");
    Some((
        p.name().to_string_lossy().to_lowercase(),
        p.exe().map(Path::to_path_buf),
        cmd,
        p.parent().map(|x| x.as_u32()),
    ))
}
