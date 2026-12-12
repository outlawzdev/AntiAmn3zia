use crate::util;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NameMode {
    #[default]
    Random,
    Svchost,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Config {
    pub name_mode: NameMode,
    pub runtime_dir: Option<String>,
    pub autostart: bool,
    pub task_name: Option<String>,
    pub stable_exe: Option<String>,
}

impl Config {
    fn path() -> PathBuf {
        util::home_dir().join("config.json")
    }

    pub fn load() -> Config {
        std::fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        ensure_home();
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(), s);
        }
    }

    pub fn runtime_dir(&mut self) -> PathBuf {
        if let Some(d) = &self.runtime_dir {
            return PathBuf::from(d);
        }
        let base = util::env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let d = base.join(util::random_letters(13));
        self.runtime_dir = Some(d.to_string_lossy().into_owned());
        self.save();
        d
    }
}

pub fn ensure_home() {
    let home = util::home_dir();
    let marker = home.join(".acl");
    if marker.exists() {
        return;
    }
    let _ = std::fs::create_dir_all(&home);
    if util::is_admin() {
        let _ = std::fs::write(&marker, b"");
        let h = home.to_string_lossy().into_owned();
        let _ = util::run_hidden(
            "icacls",
            &[
                &h,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
        );
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct TrapManifest {
    pub files: Vec<String>,
    pub dirs: Vec<String>,
    pub created: String,
}

impl TrapManifest {
    fn path() -> PathBuf {
        util::home_dir().join("traps.json")
    }

    pub fn load() -> Option<TrapManifest> {
        std::fs::read(Self::path()).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    pub fn save(&self) {
        ensure_home();
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(), s);
        }
    }

    pub fn delete() {
        let _ = std::fs::remove_file(Self::path());
    }
}
