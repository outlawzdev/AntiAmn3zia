use super::{signatures, Finding, Reasons, Severity};
use crate::{ui, util};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

const SKIP_ANY: &[&str] = &["system volume information", "$winreagent", "$windows.~bt", "$windows.~ws", "windowsapps", "winsxs", "node_modules", ".git", "msocache", "config.msi", "$sysreset"];
const DOC_EXTS: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4", "mp3", "zip", "rar", "ppt", "pptx", "csv", "gif"];
const STRONG_MARKERS: &[&str] = &["autofills", "autofill", "wallets", "creditcards", "filegrabber", "grabber", "screenshot.jpg", "screenshot.png", "screen.png", "screen.jpg"];

pub fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    let mut v = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let w = util::wide(std::ffi::OsStr::new(&root));
        if unsafe { GetDriveTypeW(w.as_ptr()) } == 3 {
            v.push(PathBuf::from(root));
        }
    }
    v
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn has_ip(name: &str) -> bool {
    name.split(|c: char| !(c.is_ascii_digit() || c == '.')).any(|t| {
        let parts: Vec<&str> = t.split('.').collect();
        parts.len() == 4 && parts.iter().all(|x| !x.is_empty() && x.len() <= 3 && x.parse::<u16>().is_ok_and(|n| n <= 255))
    })
}

fn hot_location(l: &str) -> bool {
    ["\\temp\\", "\\downloads\\", "\\users\\public\\", "\\start menu\\programs\\startup\\", "\\appdata\\locallow\\"].iter().any(|x| l.contains(x))
}

fn zone_info(p: &Path) -> Option<String> {
    let ads = format!("{}:Zone.Identifier", p.display());
    let data = std::fs::read_to_string(ads).ok()?;
    let mut urls = Vec::new();
    for line in data.lines() {
        if let Some(v) = line.strip_prefix("HostUrl=").or_else(|| line.strip_prefix("ReferrerUrl=")) {
            urls.push(v.trim().to_string());
        }
    }
    if urls.is_empty() {
        None
    } else {
        Some(urls.join(" <- "))
    }
}

pub fn analyze() -> Vec<Finding> {
    let iocs = util::iocs();
    let win = util::lower(&util::windows_dir());
    let mut roots: Vec<PathBuf> = fixed_drives();
    roots.push(util::windows_dir().join("Temp"));

    let mut out = Vec::new();
    let mut markers: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut count: u64 = 0;

    for root in &roots {
        let is_wintemp = util::lower(root).starts_with(&win);
        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e: &DirEntry| {
            if !e.file_type().is_dir() || e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy().to_lowercase();
            if SKIP_ANY.contains(&n.as_str()) {
                return false;
            }
            let l = util::lower(e.path());
            if !is_wintemp && l == win {
                return false;
            }
            !util::own_dirs().iter().any(|d| (l.clone() + "\\").starts_with(d.as_str()))
        });

        for e in walker.flatten() {
            count += 1;
            if count % 4000 == 0 {
                ui::progress(&format!("{count} entries | {}", super::processes::truncate(&e.path().display().to_string(), 90)));
            }
            let name = e.file_name().to_string_lossy().to_lowercase();
            if iocs.stealer_log_markers.contains(&name) {
                if let Some(parent) = e.path().parent() {
                    markers.entry(parent.to_path_buf()).or_default().push(name.clone());
                }
            }
            if !e.file_type().is_file() {
                continue;
            }
            if let Some(f) = check_file(e.path(), &name) {
                out.push(f);
            }
        }
    }
    ui::progress_done();
    ui::ok(&format!("{count} entries walked"));

    let mut groups: HashMap<PathBuf, Vec<(PathBuf, Vec<String>)>> = HashMap::new();
    for (dir, names) in markers {
        let strong = names.iter().filter(|n| n.ends_with(".txt") || STRONG_MARKERS.contains(&n.as_str())).count();
        if names.len() >= 3 && strong >= 2 {
            let parent = dir.parent().map(Path::to_path_buf).unwrap_or_else(|| dir.clone());
            groups.entry(parent).or_default().push((dir, names));
        }
    }
    let collections: Vec<String> = groups.iter().filter(|(_, l)| l.len() >= 3).map(|(p, _)| util::lower(p) + "\\").collect();
    for (parent, list) in groups {
        let pl = util::lower(&parent) + "\\";
        if list.len() < 3 && collections.iter().any(|c| pl.starts_with(c.as_str())) {
            continue;
        }
        if list.len() >= 3 {
            let sample: Vec<String> = list.iter().take(3).map(|(d, _)| d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).collect();
            out.push(
                Finding::new(Severity::Medium, "files", format!("{} stealer logs stored in {}", list.len(), parent.display()))
                    .detail(format!("e.g. {}", sample.join(" | ")))
                    .detail("a collection of downloaded stealer logs - not necessarily an infection of this PC, but such archives often carry malware"),
            );
            continue;
        }
        for (dir, names) in list {
            out.push(
                Finding::new(Severity::High, "files", format!("stealer log folder: {}", dir.display()))
                    .detail(format!("contains: {}", names.join(", ")))
                    .detail("typical layout of RedLine/Lumma/Vidar/Raccoon logs - data from this PC may have been collected and staged here")
                    .path(dir),
            );
        }
    }
    out
}

fn check_file(p: &Path, name: &str) -> Option<Finding> {
    let iocs = util::iocs();
    let ext = ext_of(p);
    let is_exe = iocs.exe_exts.contains(&ext);
    let is_script = iocs.script_exts.contains(&ext) && ext != "lnk";
    let is_arch = iocs.archive_exts.contains(&ext);
    if matches!(ext.as_str(), "ini" | "cfg" | "conf") {
        if !util::in_risky_location(p) || util::is_own_path(p) {
            return None;
        }
        let hooks = config_hooks(p)?;
        let mut f = Finding::new(Severity::Critical, "files", p.display().to_string())
            .path(p)
            .detail("[CRITICAL] config makes an app run a downloader/command on its events (MicroSIP-style hook dropper)");
        for h in hooks.iter().take(3) {
            f = f.detail(format!("hook: {}", super::processes::truncate(h, 220)));
        }
        return Some(f);
    }
    if !is_exe && !is_script && !is_arch && ext != "msi" {
        return None;
    }
    let l = util::lower(p);
    let risky = util::in_risky_location(p);
    let hot = hot_location(&l);
    let mut r = Reasons::new();

    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 && (is_exe || is_script) && DOC_EXTS.contains(&parts[parts.len() - 2]) {
        r.add(Severity::High, "double extension disguises an executable as a document");
    }
    if is_exe && iocs.system_names.iter().any(|s| s == name) && !util::trusted_location(p) {
        r.add(Severity::High, format!("Windows system file name '{name}' outside Windows dir"));
    }
    if is_arch && risky && has_ip(name) {
        r.add(Severity::Medium, "archive named with an IP address - typical stealer log package");
    }
    if (is_exe || is_script) && risky {
        if let Some(m) = util::family_in(name) {
            r.add(Severity::Medium, format!("file name matches malware family '{m}'"));
        }
    }

    if r.is_empty() && !risky {
        return None;
    }
    if r.is_empty() && !is_exe && !is_script && ext != "msi" {
        return None;
    }
    if util::is_own_path(p) {
        return None;
    }

    if is_exe && risky && matches!(ext.as_str(), "exe" | "scr" | "com" | "pif") {
        for (sev, why) in super::pe::exe_findings(p) {
            r.add(sev, why);
        }
    }
    if is_script && (hot || l.contains("\\startup\\")) {
        if let Some((sev, why)) = script_verdict(p, 3) {
            r.add(sev, why);
        }
    }
    if (is_exe || is_arch || ext == "msi") && hot {
        if let Some(z) = zone_info(p) {
            let zl = z.to_lowercase();
            let host = util::iocs().download_hosts.iter().find(|h| zl.contains(h.as_str()));
            let lure = util::iocs().lure_names.iter().find(|w| name.contains(w.as_str()));
            if host.is_some() || lure.is_some() {
                let unsigned = !is_exe || !util::is_signed(p);
                if unsigned {
                    let mut why = Vec::new();
                    if let Some(h) = host {
                        why.push(format!("downloaded from {h}"));
                    }
                    if let Some(w) = lure {
                        why.push(format!("lure word '{w}' in name"));
                    }
                    r.add(Severity::Medium, format!("{} (classic stealer delivery) - {}", why.join(", "), super::processes::truncate(&z, 200)));
                }
            }
        }
    }

    if r.severity() < Severity::Medium {
        return None;
    }
    let mut f = Finding::new(r.severity(), "files", p.display().to_string()).path(p);
    for t in r.texts() {
        f = f.detail(t);
    }
    if let Some(h) = util::sha256_file(p) {
        f = f.detail(format!("sha256: {h}"));
    }
    Some(f)
}

pub fn script_verdict(p: &Path, min_hits: usize) -> Option<(Severity, String)> {
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(p).ok()?;
    let text = String::from_utf8_lossy(&bytes).to_lowercase();
    let bad: Vec<&String> = util::iocs().cmdline_bad.iter().filter(|b| b.len() > 4 && text.contains(b.as_str())).collect();
    let cats = signatures::scan_bytes(&bytes);
    let exfil = cats.contains("exfil") || cats.contains("telegram") || cats.contains("browser_creds");
    if bad.len() >= min_hits || (bad.len() >= 2 && exfil) || (exfil && cats.len() >= 2) {
        let mut why: Vec<String> = bad.iter().map(|s| s.trim().to_string()).collect();
        why.extend(cats.iter().cloned());
        Some((if exfil { Severity::High } else { Severity::Medium }, format!("script with dropper/stealer code: {}", why.join(" | "))))
    } else {
        None
    }
}

fn decode_text(b: &[u8]) -> String {
    let utf16 = (b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE) || (b.len() > 64 && b.iter().skip(1).step_by(2).take(32).all(|&x| x == 0));
    if utf16 {
        let start = if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE { 2 } else { 0 };
        let w: Vec<u16> = b[start..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

pub fn config_hooks(p: &Path) -> Option<Vec<String>> {
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() == 0 || meta.len() > 512 * 1024 {
        return None;
    }
    let text = decode_text(&std::fs::read(p).ok()?);
    let runners = ["cmd.exe", "cmd /c", "cmd /d", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32"];
    let fetch = ["curl", "http://", "https://", "downloadstring", "downloadfile", "invoke-webrequest", "iwr ", "certutil", "bitsadmin", "start-bitstransfer"];
    let mut hits = Vec::new();
    for line in text.lines() {
        let Some((_, v)) = line.split_once('=') else { continue };
        let lv = v.to_lowercase();
        let run = runners.iter().any(|r| word_at(&lv, r));
        let get = fetch.iter().any(|f| lv.contains(f));
        let drop = lv.contains(".exe") && (lv.contains("%localappdata%") || lv.contains("%appdata%") || lv.contains("%temp%") || lv.contains("\\appdata\\"));
        if run && (get || drop) {
            hits.push(line.trim().to_string());
        }
    }
    if hits.is_empty() {
        None
    } else {
        Some(hits)
    }
}

fn word_at(hay: &str, w: &str) -> bool {
    let mut from = 0;
    while let Some(i) = hay[from..].find(w) {
        let at = from + i;
        let before = hay[..at].chars().next_back();
        if before.map_or(true, |c| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
            return true;
        }
        from = at + w.len();
    }
    false
}
