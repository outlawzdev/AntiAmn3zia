use crate::config::TrapManifest;
use crate::util;
use base64::Engine as _;
use rand::seq::SliceRandom;
use rand::Rng;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const WORDS: &[&str] = &[
    "abandon", "ladder", "orbit", "velvet", "canyon", "frozen", "mirror", "pilot", "harvest", "lucky", "oxygen", "random",
    "salmon", "tiger", "useful", "wagon", "zebra", "anchor", "bridge", "candle", "danger", "eagle", "fabric", "garden",
    "hollow", "island", "jungle", "kitten", "lemon", "marble", "noble", "outer", "pepper", "quarter", "rocket", "shadow",
];
const SITES: &[(&str, &str)] = &[
    ("https://accounts.google.com/signin/v2", "gmail.com"),
    ("https://www.binance.com/en/login", "mail.ru"),
    ("https://store.steampowered.com/login/", ""),
    ("https://discord.com/login", "gmail.com"),
    ("https://www.paypal.com/signin", "outlook.com"),
    ("https://vk.com/login", "yandex.ru"),
    ("https://www.coinbase.com/signin", "gmail.com"),
    ("https://github.com/session", "proton.me"),
    ("https://www.coinbase.com/", "coinbase.com")
];

pub struct Location {
    pub kind: &'static str,
    pub root: PathBuf,
    pub standard: bool,
}

struct Tracker {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl Tracker {
    fn mkdirs(&mut self, p: &Path) -> bool {
        let mut missing = Vec::new();
        let mut cur = Some(p);
        while let Some(c) = cur {
            if c.exists() {
                break;
            }
            missing.push(c.to_path_buf());
            cur = c.parent();
        }
        for d in missing.iter().rev() {
            if std::fs::create_dir(d).is_err() {
                return false;
            }
            set_not_indexed(d);
            self.dirs.push(d.clone());
        }
        true
    }

    fn write(&mut self, p: &Path, data: &[u8]) {
        if p.exists() {
            return;
        }
        if let Some(parent) = p.parent() {
            if !self.mkdirs(parent) {
                return;
            }
        }
        if std::fs::write(p, data).is_ok() {
            set_not_indexed(p);
            age(p);
            self.files.push(p.to_path_buf());
        }
    }
}

fn set_not_indexed(p: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED};
    let w = util::wide(p.as_os_str());
    unsafe {
        let a = GetFileAttributesW(w.as_ptr());
        if a != u32::MAX {
            SetFileAttributesW(w.as_ptr(), a | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        }
    }
}

fn age(p: &Path) {
    let days = rand::thread_rng().gen_range(3..240u64);
    let t = SystemTime::now() - Duration::from_secs(days * 86400 + rand::thread_rng().gen_range(0..86400));
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(p) {
        let _ = f.set_modified(t);
    }
}

fn tdf(len: usize) -> Vec<u8> {
    let mut v = b"TDF$".to_vec();
    v.extend_from_slice(&5_002_004u32.to_le_bytes());
    v.extend(util::random_bytes(len));
    v
}

fn seco(len: usize) -> Vec<u8> {
    let mut v = b"SECO".to_vec();
    v.extend_from_slice(&[0, 0, 0, 1]);
    v.extend(util::random_bytes(len));
    v
}

fn fake_user() -> String {
    let mut r = rand::thread_rng();
    let a = WORDS.choose(&mut r).unwrap();
    let b = WORDS.choose(&mut r).unwrap();
    format!("{a}.{b}{}", r.gen_range(10..9999))
}

fn fake_seed() -> String {
    let mut r = rand::thread_rng();
    (0..12).map(|_| *WORDS.choose(&mut r).unwrap()).collect::<Vec<_>>().join(" ")
}

fn telegram(t: &mut Tracker, root: &Path) {
    let td = root.join("tdata");
    t.write(&td.join(util::dz("kd")), &tdf(332));
    t.write(&td.join("settingss"), &tdf(1500));
    t.write(&td.join("usertag"), &util::random_bytes(8));
    t.write(&td.join("prefix"), &util::random_bytes(8));
    t.write(&td.join(format!("{}s", util::dz("tg"))), &tdf(1040));
    t.write(&td.join(util::dz("tg")).join("maps"), &tdf(560));
    t.write(&td.join(util::dz("tg")).join("configs"), &tdf(240));
    let dc = util::random_hex(16).to_uppercase();
    t.write(&td.join(format!("{dc}s")), &tdf(780));
    t.write(&td.join("emoji").join("cache_0"), &util::random_bytes(2048));
    t.write(&td.join("user_data").join("cache").join("0").join("binlog"), &util::random_bytes(4096));
}

fn exodus(t: &mut Tracker, root: &Path) {
    let w = root.join(util::dz("ew"));
    t.write(&w.join(util::dz("ss")), &seco(512));
    t.write(&w.join("storage.seco"), &seco(8192));
    t.write(&w.join("info.seco"), &seco(128));
    t.write(&w.join("twofactor.seco"), &seco(96));
    let pass = serde_json::json!({ "passphrase": util::random_hex(64) });
    t.write(&w.join("passphrase.json"), pass.to_string().as_bytes());
    t.write(&root.join("exodus.conf.json"), br#"{"autoLock":15,"hideBalances":false}"#);
    t.write(&root.join("window-state.json"), br#"{"width":1280,"height":800,"isMaximized":false}"#);
}

fn sqlite(t: &mut Tracker, p: &Path, init: &dyn Fn(&rusqlite::Connection) -> rusqlite::Result<()>) {
    if p.exists() {
        return;
    }
    if let Some(parent) = p.parent() {
        if !t.mkdirs(parent) {
            return;
        }
    }
    let ok = rusqlite::Connection::open(p).and_then(|c| init(&c)).is_ok();
    if ok {
        set_not_indexed(p);
        age(p);
        t.files.push(p.to_path_buf());
    } else {
        let _ = std::fs::remove_file(p);
    }
}

fn v10(len: usize) -> Vec<u8> {
    let mut v = b"v10".to_vec();
    v.extend(util::random_bytes(len));
    v
}

fn chromium(t: &mut Tracker, user_data: &Path) {
    let mut key = b"DPAPI".to_vec();
    key.extend(util::random_bytes(225));
    let mut crypt = serde_json::Map::new();
    crypt.insert(util::dz("ek").to_string(), serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(key)));
    let state = serde_json::json!({
        "os_crypt": crypt,
        "profile": { "info_cache": { "Default": { "name": "Person 1", "user_name": format!("{}@gmail.com", fake_user()) } } }
    });
    t.write(&user_data.join(util::dz("ls")), state.to_string().as_bytes());
    let def = user_data.join("Default");

    sqlite(t, &def.join(util::dz("ld")), &|c| {
        c.execute_batch(util::dz("sql_logins"))?;
        for (url, dom) in SITES {
            let user = if dom.is_empty() { fake_user() } else { format!("{}@{dom}", fake_user()) };
            c.execute(
                util::dz("sql_logins_ins"),
                rusqlite::params![url, user, v10(32)],
            )?;
        }
        Ok(())
    });
    sqlite(t, &def.join("Network").join("Cookies"), &|c| {
        c.execute_batch("CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL);")?;
        for host in [".google.com", ".discord.com", ".steamcommunity.com", ".binance.com", ".vk.com", ".roblox.com"] {
            c.execute(
                "INSERT INTO cookies VALUES (13340000000000000, ?1, '', 'session', '', ?2, '/', 13400000000000000, 1, 1, 13350000000000000, 1, 1, 1, 0, 2, 443, 13350000000000000)",
                rusqlite::params![host, v10(48)],
            )?;
        }
        Ok(())
    });
    sqlite(t, &def.join("Web Data"), &|c| {
        c.execute_batch(
            "CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY (name, value));
             CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '', use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR, nickname VARCHAR);",
        )?;
        let u = fake_user();
        c.execute("INSERT INTO autofill (name, value, value_lower) VALUES ('email', ?1, ?1)", rusqlite::params![format!("{u}@gmail.com")])?;
        c.execute(
            "INSERT INTO credit_cards (guid, name_on_card, expiration_month, expiration_year, card_number_encrypted) VALUES (?1, 'CARD HOLDER', 8, 2029, ?2)",
            rusqlite::params![util::random_hex(32), v10(32)],
        )?;
        Ok(())
    });
    t.write(&def.join("History"), &[]);
    let ext = def.join("Local Extension Settings").join(util::dz("mm"));
    let mut log = util::random_bytes(64);
    log.extend_from_slice(format!("{{\"KeyringController\":{{\"vault\":\"{{\\\"data\\\":\\\"{}\\\",\\\"iv\\\":\\\"{}\\\",\\\"salt\\\":\\\"{}\\\"}}\"}}}}", base64::engine::general_purpose::STANDARD.encode(util::random_bytes(380)), base64::engine::general_purpose::STANDARD.encode(util::random_bytes(16)), base64::engine::general_purpose::STANDARD.encode(util::random_bytes(32))).as_bytes());
    t.write(&ext.join("000003.log"), &log);
    t.write(&ext.join("CURRENT"), b"MANIFEST-000001\n");
    t.write(&ext.join("LOCK"), b"");
    t.write(&ext.join("MANIFEST-000001"), &util::random_bytes(41));
}

fn seed_note(t: &mut Tracker, p: &Path) {
    let txt = format!("metamask backup\r\n{}\r\n\r\nexodus pass: {}\r\n", fake_seed(), util::random_letters(10));
    t.write(p, txt.as_bytes());
}

fn installed(paths: &[Option<PathBuf>]) -> bool {
    paths.iter().flatten().any(|p| p.exists())
}

fn pf(sub: &str) -> Vec<Option<PathBuf>> {
    ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"].iter().map(|v| util::env_path(v).map(|b| b.join(sub))).collect()
}

pub fn app_installed(kind: &str, root: &Path) -> bool {
    match kind {
        "telegram" => root.join("Telegram.exe").exists() || root.join("Updater.exe").exists(),
        "exodus" => installed(&[util::env_path("LOCALAPPDATA").map(|l| l.join("exodus").join("Exodus.exe"))]),
        "chrome" => installed(&pf(r"Google\Chrome\Application\chrome.exe")),
        "brave" => installed(&pf(r"BraveSoftware\Brave-Browser\Application\brave.exe")),
        "opera" => installed(&[util::env_path("LOCALAPPDATA").map(|l| l.join(r"Programs\Opera\opera.exe"))]),
        _ => false,
    }
}

pub fn locations() -> Vec<Location> {
    let mut v = Vec::new();
    let appdata = util::env_path("APPDATA");
    let local = util::env_path("LOCALAPPDATA");
    let docs = dirs::document_dir();
    let mut add = |kind: &'static str, root: Option<PathBuf>, standard: bool| {
        if let Some(r) = root {
            v.push(Location { kind, root: r, standard });
        }
    };
    add("telegram", appdata.as_ref().map(|a| a.join("Telegram Desktop")), true);
    add("exodus", appdata.as_ref().map(|a| a.join("Exodus")), true);
    add("chrome", local.as_ref().map(|l| l.join(r"Google\Chrome\User Data")), true);
    add("brave", local.as_ref().map(|l| l.join(r"BraveSoftware\Brave-Browser\User Data")), true);
    add("opera", appdata.as_ref().map(|a| a.join(r"Opera Software\Opera Stable")), true);
    add("telegram", docs.as_ref().map(|d| d.join("Telegram Desktop")), false);
    add("exodus", docs.as_ref().map(|d| d.join("Exodus Backup")), false);
    add("seed", docs.as_ref().map(|d| d.join("wallet seed.txt")), false);
    let sys = util::windows_dir().components().next().map(|c| util::lower(Path::new(c.as_os_str())));
    for d in crate::scan::files::fixed_drives() {
        let dl = util::lower(&d);
        if sys.as_deref().is_some_and(|s| dl.starts_with(s)) {
            continue;
        }
        add("telegram", Some(d.join("Telegram Desktop")), false);
    }
    v
}

pub fn create_all() -> (TrapManifest, Vec<(String, PathBuf)>, Vec<(String, PathBuf, &'static str)>) {
    let mut t = Tracker { files: Vec::new(), dirs: Vec::new() };
    let mut made = Vec::new();
    let mut skipped = Vec::new();
    for loc in locations() {
        if loc.root.exists() {
            skipped.push((loc.kind.to_string(), loc.root.clone(), "already exists (real data, not touched)"));
            continue;
        }
        if loc.standard && app_installed(loc.kind, &loc.root) {
            skipped.push((loc.kind.to_string(), loc.root.clone(), "app is installed"));
            continue;
        }
        let before = t.files.len();
        match loc.kind {
            "telegram" => telegram(&mut t, &loc.root),
            "exodus" => exodus(&mut t, &loc.root),
            "chrome" | "brave" => chromium(&mut t, &loc.root),
            "opera" => chromium(&mut t, &loc.root),
            "seed" => seed_note(&mut t, &loc.root),
            _ => {}
        }
        if t.files.len() > before {
            made.push((loc.kind.to_string(), loc.root.clone()));
        }
    }
    let m = TrapManifest {
        files: t.files.iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        dirs: t.dirs.iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        created: chrono::Local::now().to_rfc3339(),
    };
    (m, made, skipped)
}

pub fn remove(m: &TrapManifest) -> (usize, usize) {
    let mut f = 0;
    for p in &m.files {
        if std::fs::remove_file(p).is_ok() {
            f += 1;
        }
    }
    let mut d = 0;
    for p in m.dirs.iter().rev() {
        if std::fs::remove_dir(p).is_ok() {
            d += 1;
        }
    }
    (f, d)
}

pub fn prune_installed(m: &mut TrapManifest) -> usize {
    let mut removed = 0;
    for loc in locations().into_iter().filter(|l| l.standard) {
        if !app_installed(loc.kind, &loc.root) {
            continue;
        }
        let prefix = util::lower(&loc.root) + "\\";
        let (gone, keep): (Vec<String>, Vec<String>) = m.files.drain(..).partition(|f| util::lower(Path::new(f)).starts_with(&prefix));
        m.files = keep;
        for f in gone {
            if std::fs::remove_file(&f).is_ok() {
                removed += 1;
            }
        }
        let (dirs_gone, dirs_keep): (Vec<String>, Vec<String>) = m.dirs.drain(..).partition(|d| (util::lower(Path::new(d)) + "\\").starts_with(&prefix));
        m.dirs = dirs_keep;
        for d in dirs_gone.iter().rev() {
            let _ = std::fs::remove_dir(d);
        }
    }
    removed
}
