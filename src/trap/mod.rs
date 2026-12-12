pub mod autostart;
pub mod decoys;
pub mod monitor_etw;
pub mod monitor_fallback;
pub mod response;

use crate::config::{Config, TrapManifest};
use crate::{launcher, ui, util};
use colored::Colorize;
use response::Responder;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn instance_id() -> String {
    let mut cfg = Config::load();
    let rt = cfg.runtime_dir();
    rt.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "aa3z".into())
}

fn trace_name() -> String {
    format!("{}-etw", instance_id())
}

fn acquire_single_instance() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let scope = if util::is_admin() { "Global" } else { "Local" };
    let name = util::wide(std::ffi::OsStr::new(&format!("{scope}\\{}", instance_id())));
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        !h.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

fn print_result(made: &[(String, PathBuf)], skipped: &[(String, PathBuf, &str)]) {
    for (k, p) in made {
        ui::ok(&format!("{:<9} {}", k, p.display()));
    }
    for (k, p, why) in skipped {
        println!("    {} {:<9} {} - {}", "skip".bright_black(), k, p.display(), why.bright_black());
    }
}

pub fn setup_interactive() {
    ui::clear();
    ui::banner();
    ui::step("honeypot: fake Telegram tdata, browser profiles (logins/cookies/MetaMask), Exodus wallet");

    let existing = TrapManifest::load().filter(|m| m.files.iter().any(|f| Path::new(f).exists()));
    let manifest = match existing {
        Some(m) if !ui::yes(&format!("decoys already exist ({} files). recreate?", m.files.len())) => m,
        Some(m) => {
            decoys::remove(&m);
            create()
        }
        None => create(),
    };
    if manifest.files.is_empty() {
        ui::err("no decoys created (all locations hold real data or apps are installed)");
        ui::pause();
        return;
    }

    if ui::yes("enable autostart (runs 24/7 in background, starts with Windows)?") {
        if !util::is_admin() {
            ui::err("autostart needs admin rights - restart the program as administrator");
            ui::pause();
            return;
        }
        let mut cfg = Config::load();
        let Some(exe) = launcher::install_stable_copy(&mut cfg) else {
            ui::err("cannot copy program to ProgramData");
            ui::pause();
            return;
        };
        let task = cfg.task_name.clone().unwrap_or_default();
        match autostart::install(&exe, &task) {
            Ok(()) => {
                cfg.autostart = true;
                cfg.save();
                ui::ok(&format!("autostart task '{task}' created"));
                match autostart::run_now(&task) {
                    Ok(()) => ui::ok("trap started in background under a random process name"),
                    Err(e) => ui::err(&format!("cannot start task: {e}")),
                }
                ui::ok(&format!("log: {}", response::log_path().display()));
            }
            Err(e) => ui::err(&format!("cannot create task: {e}")),
        }
        ui::pause();
        return;
    }

    println!();
    ui::ok("trap is active in this window - close it to stop");
    monitor(manifest, true);
    ui::pause();
}

fn create() -> TrapManifest {
    let (m, made, skipped) = decoys::create_all();
    m.save();
    print_result(&made, &skipped);
    ui::ok(&format!("{} decoy files created", m.files.len()));
    m
}

pub fn run_background() {
    let mut m = match TrapManifest::load() {
        Some(m) if !m.files.is_empty() => m,
        _ => {
            let (m, _, _) = decoys::create_all();
            m.save();
            m
        }
    };
    if decoys::prune_installed(&mut m) > 0 {
        m.save();
    }
    monitor(m, false);
}

fn monitor(m: TrapManifest, console: bool) {
    if !acquire_single_instance() {
        if console {
            ui::warn("another trap instance is already running (background/autostart)");
        }
        return;
    }
    let files: Vec<String> = m.files.iter().filter(|f| Path::new(f).exists()).cloned().collect();
    let responder = Arc::new(Responder::new(console));
    let (tx, rx) = mpsc::channel::<(u32, String)>();
    let worker = responder.clone();
    std::thread::spawn(move || {
        for (pid, file) in rx {
            worker.handle(pid, file);
        }
    });

    if util::is_admin() {
        let tx2 = tx.clone();
        match monitor_etw::start(&files, &trace_name(), move |pid, f| {
            let _ = tx2.send((pid, f));
        }) {
            Ok(trace) => {
                if console {
                    ui::ok(&format!("ETW kernel file monitor on {} decoy files", files.len()));
                }
                let _keep = trace;
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            }
            Err(e) => {
                if console {
                    ui::warn(&format!("ETW failed ({e}), using handle polling"));
                }
            }
        }
    } else if console {
        ui::warn("no admin: using handle polling (fast stealers may slip through)");
    }
    monitor_fallback::run(&files, move |pid, f| {
        let _ = tx.send((pid, f));
    });
}

pub fn remove_all() {
    let killed = launcher::kill_other_instances();
    if killed > 0 {
        ui::ok(&format!("stopped {killed} background instance(s)"));
    }
    let _ = ferrisetw::trace::stop_trace_by_name(&trace_name());
    let mut cfg = Config::load();
    if let Some(task) = cfg.task_name.clone() {
        if autostart::remove(&task).is_ok() {
            ui::ok("autostart task removed");
        }
    }
    match TrapManifest::load() {
        Some(m) => {
            let (f, d) = decoys::remove(&m);
            TrapManifest::delete();
            ui::ok(&format!("removed {f} decoy files, {d} folders"));
        }
        None => ui::warn("no decoys found"),
    }
    if let Some(s) = cfg.stable_exe.take() {
        let _ = std::fs::remove_file(s);
    }
    cfg.autostart = false;
    cfg.save();
}
