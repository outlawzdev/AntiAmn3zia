
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;


#[derive(Deserialize, Debug, Clone)]
pub struct C2Domain {
    pub p: String,
    pub why: String,
    pub sev: String,
}

#[derive(Deserialize, Debug)]
pub struct Iocs {
    pub c2_domains: Vec<C2Domain>,
    pub allowed_net_procs: Vec<String>,
    pub rat_ports: Vec<u16>,
    pub system_names: Vec<String>,
    pub hollow_targets: Vec<String>,
    pub malware_names: Vec<String>,
    pub sig_categories: HashMap<String, Vec<String>>,
    pub stealer_log_markers: Vec<String>,
    pub download_hosts: Vec<String>,
    pub lure_names: Vec<String>,
    pub cmdline_bad: Vec<String>,
    pub script_exts: Vec<String>,
    pub exe_exts: Vec<String>,
    pub archive_exts: Vec<String>,
    pub decoy: HashMap<String, String>,
}

const IOC_KEY: &[u8] = b"AntiAmn3zia::ioc::v1";
static IOC_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/iocs.bin"));

pub fn iocs() -> &'static Iocs {
    static CELL: OnceLock<Iocs> = OnceLock::new();
    CELL.get_or_init(|| {
        let raw: Vec<u8> = IOC_BLOB
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ IOC_KEY[i % IOC_KEY.len()] ^ (i as u8).wrapping_mul(31))
            .collect();
        serde_json::from_slice(&raw).expect("embedded IOC database is corrupt")
    })
}

pub fn dz(k: &str) -> &'static str {
    iocs().decoy.get(k).map(|s| s.as_str()).unwrap_or("")
}

pub fn family_in(text: &str) -> Option<&'static String> {
    let t = text.to_lowercase();
    let tokens: Vec<&str> = t.split(|c: char| !c.is_ascii_alphanumeric()).filter(|x| !x.is_empty()).collect();
    iocs().malware_names.iter().find(|m| {
        if m.len() >= 7 || m.contains(' ') {
            t.contains(m.as_str())
        } else {
            tokens.iter().any(|tok| tok == m || (tok.starts_with(m.as_str()) && tok[m.len()..].chars().all(|c| c.is_ascii_digit())))
        }
    })
}

pub fn match_c2(host: &str) -> Option<&'static C2Domain> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    iocs().c2_domains.iter().find(|d| {
        let p = d.p.to_ascii_lowercase();
        if p.contains('/') {
            h.contains(&p)
        } else {
            h == p || h.ends_with(&format!(".{p}"))
        }
    })
}


pub fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from)
}

pub fn home_dir() -> PathBuf {
    let base = env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("AntiAmn3zia")
}

pub fn quarantine_dir() -> PathBuf {
    home_dir().join("quarantine")
}

pub fn windows_dir() -> PathBuf {
    env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

pub fn lower(p: &Path) -> String {
    p.to_string_lossy().to_lowercase().replace('/', "\\")
}

pub fn risky_roots() -> Vec<PathBuf> {
    let mut v = Vec::new();
    for var in ["TEMP", "APPDATA", "LOCALAPPDATA", "PUBLIC", "ProgramData"] {
        if let Some(p) = env_path(var) {
            v.push(p);
        }
    }
    if let Some(p) = dirs::download_dir() {
        v.push(p);
    }
    if let Some(p) = dirs::desktop_dir() {
        v.push(p);
    }
    if let Some(p) = dirs::document_dir() {
        v.push(p);
    }
    v.push(windows_dir().join("Temp"));
    if let Some(up) = env_path("USERPROFILE") {
        v.push(up.join("AppData").join("LocalLow"));
    }
    v
}

pub fn trusted_location(p: &Path) -> bool {
    let l = lower(p);
    let win = lower(&windows_dir());
    let writable_win_subdirs = ["\\temp\\", "\\tasks\\", "\\tracing\\", "\\spool\\drivers\\color\\", "\\debug\\"];
    if l.starts_with(&(win.clone() + "\\")) {
        let rest = &l[win.len()..];
        return !writable_win_subdirs.iter().any(|s| rest.contains(s));
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(pf) = env_path(var) {
            if l.starts_with(&(lower(&pf) + "\\")) {
                return true;
            }
        }
    }
    let pd = lower(&env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")));
    l.starts_with(&(pd + "\\microsoft\\windows defender\\"))
}

pub fn in_risky_location(p: &Path) -> bool {
    let l = lower(p);
    if trusted_location(p) {
        return false;
    }
    risky_roots().iter().any(|r| {
        let rl = lower(r);
        !rl.is_empty() && l.starts_with(&(rl + "\\"))
    })
}

pub fn own_dirs() -> &'static [String] {
    static D: OnceLock<Vec<String>> = OnceLock::new();
    D.get_or_init(|| {
        let mut v = vec![lower(&home_dir()) + "\\"];
        if let Some(rt) = crate::config::Config::load().runtime_dir {
            v.push(lower(Path::new(&rt)) + "\\");
        }
        v
    })
}

pub fn is_own_path(p: &Path) -> bool {
    let l = lower(p);
    if own_dirs().iter().any(|d| l.starts_with(d.as_str())) {
        return true;
    }
    match own_hash() {
        Some(h) if p.is_file() => quick_same_size(p) && sha256_file(p).as_deref() == Some(h),
        _ => false,
    }
}

fn quick_same_size(p: &Path) -> bool {
    static SIZE: OnceLock<u64> = OnceLock::new();
    let own = *SIZE.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|e| std::fs::metadata(e).ok())
            .map(|m| m.len())
            .unwrap_or(0)
    });
    std::fs::metadata(p).map(|m| m.len() == own).unwrap_or(false)
}

pub fn own_hash() -> Option<&'static str> {
    static H: OnceLock<Option<String>> = OnceLock::new();
    H.get_or_init(|| std::env::current_exe().ok().and_then(|e| sha256_file(&e)))
        .as_deref()
}


pub fn sha256_file(p: &Path) -> Option<String> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}


pub fn random_letters(n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n).map(|_| rng.gen_range(b'a'..=b'z') as char).collect()
}

pub fn random_hex(n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n).map(|_| format!("{:x}", rng.gen_range(0..16u8))).collect()
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    (0..n).map(|_| rng.gen()).collect()
}


pub fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn is_signed(p: &Path) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let key = lower(p);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap().get(&key) {
        return *v;
    }
    let v = verify_trust(p);
    cache.lock().unwrap().insert(key, v);
    v
}

fn verify_trust(p: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::*;
    let path = wide(p.as_os_str());
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = path.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut _ as *mut _,
        );
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut _);
        status == 0
    }
}

pub fn run_hidden(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn powershell_json(script: &str) -> Option<serde_json::Value> {
    let full = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='SilentlyContinue'; {script}"
    );
    let out = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full],
    )?;
    let t = out.trim().trim_start_matches('\u{feff}');
    if t.is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    Some(match v {
        serde_json::Value::Array(_) => v,
        other => serde_json::Value::Array(vec![other]),
    })
}

pub fn json_str(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn store_quarantine(p: &Path, reason: &str) -> std::io::Result<PathBuf> {
    let qdir = quarantine_dir();
    std::fs::create_dir_all(&qdir)?;
    let data = std::fs::read(p)?;
    let hash = hex::encode(Sha256::digest(&data));
    let wrapped: Vec<u8> = data.iter().map(|b| b ^ 0xA5).collect();
    let qpath = qdir.join(format!("{hash}.quar"));
    std::fs::write(&qpath, wrapped)?;
    let meta = serde_json::json!({
        "original_path": p.to_string_lossy(),
        "sha256": hash,
        "reason": reason,
        "time": chrono::Local::now().to_rfc3339(),
        "note": "content XOR 0xA5; restore by XOR-ing back"
    });
    std::fs::write(qdir.join(format!("{hash}.json")), serde_json::to_string_pretty(&meta)?)?;
    Ok(qpath)
}

fn delete_retry(p: &Path) -> std::io::Result<()> {
    let mut last = Ok(());
    for _ in 0..10 {
        last = std::fs::remove_file(p);
        if last.is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    last
}

pub fn quarantine_file(p: &Path, reason: &str) -> std::io::Result<PathBuf> {
    match store_quarantine(p, reason) {
        Ok(q) => {
            if delete_retry(p).is_err() {
                std::fs::rename(p, p.with_extension("quarantined"))?;
            }
            Ok(q)
        }
        Err(_) => {
            delete_retry(p)?;
            Ok(PathBuf::from("deleted (quarantine folder not writable)"))
        }
    }
}

pub fn kill_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

pub fn pids_by_exe(p: &Path) -> Vec<u32> {
    let target = lower(p);
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    sys.processes()
        .iter()
        .filter(|(_, pr)| pr.exe().is_some_and(|e| lower(e) == target))
        .map(|(pid, _)| pid.as_u32())
        .collect()
}
