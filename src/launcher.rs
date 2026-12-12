use crate::config::{Config, NameMode};
use crate::util;
use std::path::{Path, PathBuf};

pub fn relaunch(args: &[&str], background: bool) -> ! {
    let mut cfg = Config::load();
    let rt = cfg.runtime_dir();
    let _ = std::fs::create_dir_all(&rt);
    cleanup(&rt);

    let target = match cfg.name_mode {
        NameMode::Random => rt.join(format!("{}.exe", util::random_letters(13))),
        NameMode::Svchost => {
            let d = rt.join(util::random_letters(8));
            let _ = std::fs::create_dir_all(&d);
            d.join("svchost.exe")
        }
    };

    let me = std::env::current_exe().expect("current_exe");
    let exe = match std::fs::copy(&me, &target) {
        Ok(_) => target,
        Err(_) => me,
    };

    let flags = if background { util::CREATE_NO_WINDOW } else { util::CREATE_NEW_CONSOLE };
    match spawn_detached(&exe, args, flags) {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("relaunch failed: {e}");
            std::process::exit(1)
        }
    }
}

fn spawn_detached(exe: &Path, args: &[&str], flags: u32) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW};
    let mut line = format!("\"{}\"", exe.display());
    for a in args {
        line.push(' ');
        line.push_str(a);
    }
    let mut cmd = util::wide(std::ffi::OsStr::new(&line));
    let app = util::wide(exe.as_os_str());
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    Ok(())
}

fn cleanup(rt: &Path) {
    let me = std::env::current_exe().ok();
    let Ok(rd) = std::fs::read_dir(rt) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if Some(&p) == me.as_ref() || me.as_ref().is_some_and(|m| m.starts_with(&p)) {
            continue;
        }
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}

pub fn set_title() {
    use windows_sys::Win32::System::Console::SetConsoleTitleW;
    let name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_owned()))
        .unwrap_or_default();
    let w = util::wide(&name);
    unsafe {
        SetConsoleTitleW(w.as_ptr());
    }
}

pub fn install_stable_copy(cfg: &mut Config) -> Option<PathBuf> {
    crate::config::ensure_home();
    let name = cfg.task_name.get_or_insert_with(|| util::random_letters(13)).clone();
    let dst = util::home_dir().join(format!("{name}.exe"));
    let me = std::env::current_exe().ok()?;
    if me != dst {
        std::fs::copy(&me, &dst).ok()?;
    }
    cfg.stable_exe = Some(dst.to_string_lossy().into_owned());
    cfg.save();
    Some(dst)
}

pub fn kill_other_instances() -> usize {
    let cfg = Config::load();
    let mut dirs: Vec<PathBuf> = vec![util::home_dir()];
    if let Some(rt) = cfg.runtime_dir {
        dirs.push(PathBuf::from(rt));
    }
    let me = std::process::id();
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    let mut n = 0;
    for (pid, p) in sys.processes() {
        if pid.as_u32() == me {
            continue;
        }
        if let Some(exe) = p.exe() {
            let l = util::lower(exe);
            if dirs.iter().any(|d| l.starts_with(&(util::lower(d) + "\\"))) && util::kill_pid(pid.as_u32()) {
                n += 1;
            }
        }
    }
    n
}
