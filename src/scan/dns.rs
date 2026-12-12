use super::{Finding, Severity};
use crate::util;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

#[derive(Default)]
pub struct DnsCache {
    pub names: BTreeSet<String>,
    pub by_ip: HashMap<IpAddr, BTreeSet<String>>,
}

impl DnsCache {
    pub fn domains_for(&self, ip: &IpAddr) -> Vec<String> {
        self.by_ip.get(ip).map(|s| s.iter().cloned().collect()).unwrap_or_default()
    }
}

pub fn cache() -> DnsCache {
    let mut c = DnsCache::default();
    let Some(v) = util::powershell_json(
        "Get-DnsClientCache | Select-Object Entry,Name,Data,Type | ConvertTo-Json -Compress",
    ) else {
        return c;
    };
    for e in v.as_array().into_iter().flatten() {
        let entry = util::json_str(e, "Entry").to_lowercase();
        let name = util::json_str(e, "Name").to_lowercase();
        let data = util::json_str(e, "Data");
        for n in [&entry, &name] {
            if !n.is_empty() {
                c.names.insert(n.clone());
            }
        }
        if let Ok(ip) = data.trim().parse::<IpAddr>() {
            let set = c.by_ip.entry(ip).or_default();
            for n in [&entry, &name] {
                if !n.is_empty() {
                    set.insert(n.clone());
                }
            }
        }
    }
    c
}

pub fn analyze(c: &DnsCache) -> Vec<Finding> {
    let mut out = Vec::new();
    for name in &c.names {
        if let Some(d) = util::match_c2(name) {
            let ips: Vec<String> = c
                .by_ip
                .iter()
                .filter(|(_, n)| n.contains(name))
                .map(|(ip, _)| ip.to_string())
                .collect();
            let sev = Severity::parse(&d.sev);
            let sev = if sev > Severity::Medium { Severity::Medium } else { sev };
            let mut f = Finding::new(sev, "dns", format!("recently resolved: {name}"))
                .detail(d.why.clone())
                .detail("found in DNS cache - something on this PC contacted it; see live connections / Sysmon for the process");
            if !ips.is_empty() {
                f = f.detail(format!("ips: {}", ips.join(", ")));
            }
            out.push(f);
        }
    }
    out
}
