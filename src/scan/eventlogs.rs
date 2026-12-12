use super::processes::truncate;
use super::{Finding, Severity};
use crate::util;
use std::path::Path;

fn events(log: &str, ids: &str, days: u32, max: u32, fields: &str) -> Vec<serde_json::Value> {
    let script = format!(
        "Get-WinEvent -FilterHashtable @{{LogName='{log}'; Id={ids}; StartTime=(Get-Date).AddDays(-{days})}} -MaxEvents {max} | ForEach-Object {{ $x=[xml]$_.ToXml(); $d=@{{T=$_.TimeCreated.ToString('s'); Id=$_.Id; L=$_.Level}}; foreach($n in $x.Event.EventData.Data){{ if('{fields}'.Split(',') -contains $n.Name){{ $d[$n.Name]=[string]$n.'#text' }} }}; [pscustomobject]$d }} | ConvertTo-Json -Compress"
    );
    util::powershell_json(&script).and_then(|v| v.as_array().cloned()).unwrap_or_default()
}

pub fn analyze() -> Vec<Finding> {
    let mut out = Vec::new();
    defender_detections(&mut out);
    defender_exclusions(&mut out);
    powershell_blocks(&mut out);
    new_services(&mut out);
    sysmon(&mut out);
    dns_client(&mut out);
    firewall_log(&mut out);
    hosts_file(&mut out);
    out
}

fn defender_detections(out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    for e in events("Microsoft-Windows-Windows Defender/Operational", "1116,1117", 60, 100, "Threat Name,Path,Process Name,Action Name,Severity Name") {
        let name = util::json_str(&e, "Threat Name");
        if !seen.insert((name.clone(), util::json_str(&e, "Path"))) {
            continue;
        }
        let lname = name.to_lowercase();
        let stealer = ["stealer", "redline", "lumma", "vidar", "raccoon", "agenttesla", "rat", "remcos", "njrat", "asyncrat", "quasar", "xworm", "dcrat", "spy:", "pws:", "backdoor:", "trojanspy"]
            .iter()
            .any(|k| lname.contains(k));
        let path = util::json_str(&e, "Path");
        let lp = path.to_lowercase();
        let persisted = lp.contains("runkey:") || lp.contains("regkey:") || lp.contains("taskscheduler:") || lp.contains("startup:");
        let executed = persisted || lp.contains("cmdline:") || lp.contains("process:") || lp.contains("behavior:");
        let sev = if stealer || executed { Severity::High } else { Severity::Medium };
        let action = if util::json_str(&e, "Id") == "1117" { "action taken" } else { "detected" };
        let mut f = Finding::new(sev, "eventlog", format!("Defender {action}: {name}"))
            .detail(format!("time: {}", util::json_str(&e, "T")))
            .detail(format!("path: {path}"))
            .detail(format!("process: {}", util::json_str(&e, "Process Name")))
            .detail(format!("action: {}", util::json_str(&e, "Action Name")));
        if executed {
            f = f.detail(if persisted {
                "[HIGH] malware already ran here and created autostart before Defender caught it - treat this PC's passwords/sessions as stolen"
            } else {
                "[HIGH] malicious command line was executed on this PC (dropper/loader)"
            });
        }
        if stealer {
            f = f.detail("[HIGH] stealer/RAT family: passwords, cookies, sessions may already be stolen - change passwords from a clean device");
        }
        out.push(f);
    }
}

fn defender_exclusions(out: &mut Vec<Finding>) {
    let Some(v) = util::powershell_json("Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension | ConvertTo-Json -Compress") else {
        return;
    };
    for e in v.as_array().into_iter().flatten() {
        for (k, kind) in [("ExclusionPath", "path"), ("ExclusionProcess", "process"), ("ExclusionExtension", "extension")] {
            let items: Vec<String> = match e.get(k) {
                Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                Some(serde_json::Value::String(s)) => vec![s.clone()],
                _ => vec![],
            };
            for it in items {
                if it.starts_with("N/A") {
                    continue;
                }
                let l = it.to_lowercase();
                let broad = l.len() <= 3 || matches!(l.as_str(), "exe" | ".exe" | "dll" | ".dll" | "c:\\" | "c:\\users" | "c:\\windows" | "c:\\programdata");
                let hot = l.contains("\\temp") || l.contains("\\appdata\\roaming") || l.contains("\\programdata") || l.contains("\\users\\public") || l.contains("\\startup");
                let dev = ["jetbrains", "visual studio", "microsoft", "docker", "nvidia", "steam", "unity", "android", ".gradle", ".m2", "node_modules", "rustup", ".cargo", "python"].iter().any(|x| l.contains(x));
                let sev = if broad || (hot && !dev) {
                    Severity::High
                } else if util::in_risky_location(Path::new(&it)) || l.contains("\\appdata") {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                if sev >= Severity::Medium {
                    out.push(
                        Finding::new(sev, "defense-evasion", format!("Defender exclusion ({kind}): {it}"))
                            .detail("stealers/loaders add Defender exclusions to survive; remove if you did not add it"),
                    );
                }
            }
        }
    }
}

fn powershell_blocks(out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    let mut n = 0;
    for e in events("Microsoft-Windows-PowerShell/Operational", "4104", 30, 500, "ScriptBlockText") {
        if util::json_str(&e, "L") != "3" {
            continue;
        }
        let text = util::json_str(&e, "ScriptBlockText");
        let l = text.to_lowercase();
        if l.contains("cmdletization") || l.contains("[console]::outputencoding=[text.encoding]::utf8; $erroractionpreference='silentlycontinue'") {
            continue;
        }
        let hits: Vec<&String> = util::iocs().cmdline_bad.iter().filter(|b| b.len() > 4 && l.contains(b.as_str())).collect();
        if hits.len() < 2 {
            continue;
        }
        let key: String = l.chars().filter(|c| !c.is_whitespace()).take(160).collect();
        if !seen.insert(key) {
            continue;
        }
        let sev = if hits.len() >= 3 { Severity::High } else { Severity::Medium };
        out.push(
            Finding::new(sev, "eventlog", "PowerShell flagged a suspicious script block")
                .detail(format!("time: {}", util::json_str(&e, "T")))
                .detail(format!("matches: {}", hits.iter().map(|s| s.trim()).collect::<Vec<_>>().join(" | ")))
                .detail(format!("script: {}", truncate(&text.replace(['\r', '\n'], " "), 300))),
        );
        n += 1;
        if n >= 25 {
            break;
        }
    }
}

fn new_services(out: &mut Vec<Finding>) {
    for e in events("System", "7045", 60, 200, "ServiceName,ImagePath") {
        let img = util::json_str(&e, "ImagePath");
        let (r, _) = super::persistence::evaluate(&img);
        if r.severity() >= Severity::Medium {
            let mut f = Finding::new(r.severity(), "eventlog", format!("service installed: {}", util::json_str(&e, "ServiceName")))
                .detail(format!("time: {}", util::json_str(&e, "T")))
                .detail(format!("image: {}", truncate(&img, 300)));
            for t in r.texts() {
                f = f.detail(t);
            }
            out.push(f);
        }
    }
}

fn allowed_image(image: &str) -> bool {
    let p = Path::new(image);
    let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    util::iocs().allowed_net_procs.contains(&name) && (util::trusted_location(p) || util::is_signed(p))
}

fn sysmon(out: &mut Vec<Finding>) {
    for e in events("Microsoft-Windows-Sysmon/Operational", "22", 14, 3000, "Image,QueryName") {
        let q = util::json_str(&e, "QueryName");
        let img = util::json_str(&e, "Image");
        if let Some(d) = util::match_c2(&q) {
            if !allowed_image(&img) {
                out.push(
                    Finding::new(Severity::parse(&d.sev), "sysmon", format!("{} resolved {q}", Path::new(&img).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(img.clone())))
                        .detail(d.why.clone())
                        .detail(format!("image: {img}"))
                        .detail(format!("time: {}", util::json_str(&e, "T")))
                        .path(img.clone()),
                );
            }
        }
    }
    let ports = &util::iocs().rat_ports;
    for e in events("Microsoft-Windows-Sysmon/Operational", "3", 14, 3000, "Image,DestinationIp,DestinationPort,DestinationHostname") {
        let img = util::json_str(&e, "Image");
        let host = util::json_str(&e, "DestinationHostname");
        let port: u16 = util::json_str(&e, "DestinationPort").parse().unwrap_or(0);
        let c2 = util::match_c2(&host);
        if (c2.is_some() || ports.contains(&port)) && !allowed_image(&img) {
            out.push(
                Finding::new(Severity::High, "sysmon", format!("network connection to {}:{port}", if host.is_empty() { util::json_str(&e, "DestinationIp") } else { host.clone() }))
                    .detail(c2.map(|d| d.why.clone()).unwrap_or_else(|| "RAT-typical port".into()))
                    .detail(format!("image: {img}"))
                    .detail(format!("time: {}", util::json_str(&e, "T")))
                    .path(img.clone()),
            );
        }
    }
}

fn dns_client(out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    for e in events("Microsoft-Windows-DNS-Client/Operational", "3008", 14, 5000, "QueryName") {
        let q = util::json_str(&e, "QueryName").to_lowercase();
        if let Some(d) = util::match_c2(&q) {
            if seen.insert(q.clone()) {
                out.push(
                    Finding::new(Severity::Low, "dns-log", format!("DNS query logged: {q}"))
                        .detail(d.why.clone())
                        .detail(format!("last seen: {}", util::json_str(&e, "T"))),
                );
            }
        }
    }
}

fn firewall_log(out: &mut Vec<Finding>) {
    let p = util::windows_dir().join(r"System32\LogFiles\Firewall\pfirewall.log");
    let Ok(data) = std::fs::read_to_string(&p) else { return };
    let ports = &util::iocs().rat_ports;
    let mut hits: std::collections::BTreeMap<String, u32> = Default::default();
    for line in data.lines() {
        if line.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = line.split_whitespace().collect();
        if c.len() < 8 || c[2] != "ALLOW" || !c.get(16).is_some_and(|d| *d == "SEND") {
            continue;
        }
        let dport: u16 = c[7].parse().unwrap_or(0);
        if ports.contains(&dport) {
            if let Ok(ip) = c[5].parse::<std::net::IpAddr>() {
                if super::network::is_public(&ip) {
                    *hits.entry(format!("{}:{}", c[5], dport)).or_default() += 1;
                }
            }
        }
    }
    for (dst, n) in hits {
        out.push(
            Finding::new(Severity::Medium, "firewall-log", format!("outbound to RAT-typical port {dst}"))
                .detail(format!("{n} connections in pfirewall.log")),
        );
    }
}

fn hosts_file(out: &mut Vec<Finding>) {
    let p = util::windows_dir().join(r"System32\drivers\etc\hosts");
    let Ok(data) = std::fs::read_to_string(&p) else { return };
    let protected = ["microsoft", "windowsupdate", "defender", "kaspersky", "eset", "avast", "avg", "drweb", "malwarebytes", "virustotal", "bitdefender", "norton", "mcafee", "telegram", "exodus", "binance", "metamask"];
    for line in data.lines() {
        let l = line.trim().trim_start_matches('\u{feff}').to_lowercase();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if protected.iter().any(|k| l.contains(k)) {
            out.push(
                Finding::new(Severity::High, "hosts", format!("hosts file redirects: {}", line.trim()))
                    .detail("blocking AV/update sites or phishing crypto/telegram domains via hosts is a malware trick")
                    .path(p.clone()),
            );
        }
    }
}
