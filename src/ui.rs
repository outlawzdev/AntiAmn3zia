use colored::Colorize;
use std::io::{self, Write};

const BANNER: &str = r#"
    ___          __  _ ___                   _____      _
   /   |  ____  / /_(_)   |  ____ ___  ____ |__  /___  (_)___ _
  / /| | / __ \/ __/ / /| | / __ `__ \/ __ \ /_ <_  / / / __ `/
 / ___ |/ / / / /_/ / ___ |/ / / / / / / / /__/ // /_/ / /_/ /
/_/  |_/_/ /_/\__/_/_/  |_/_/ /_/ /_/_/ /_/____//___/_/\__,_/
"#;

pub fn init() {
    let _ = colored::control::set_virtual_terminal(true);
}

pub fn clear() {
    print!("\x1b[2J\x1b[H");
    let _ = io::stdout().flush();
}

pub fn banner() {
    println!("{}", BANNER.bright_magenta().bold());
    let admin = if crate::util::is_admin() { "admin".green() } else { "no admin".red() };
    println!("  {} | {}\n", "developed by github.com/outlawzdev".bright_black(), admin);
}

pub fn menu() {
    println!("  {} scan pc for malwares ( stealer , rat )", "1.".bright_cyan().bold());
    println!("  {} create a honeypot for malware", "2.".bright_cyan().bold());
    println!("  {} remove honeypot / disable autostart", "3.".bright_cyan().bold());
    println!("  {} check connections (live)", "4.".bright_cyan().bold());
    println!("  {} settings", "5.".bright_cyan().bold());
    println!("  {} exit\n", "0.".bright_cyan().bold());
}

pub fn prompt(msg: &str) -> String {
    print!("{} {} ", ">".bright_magenta().bold(), msg);
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => std::process::exit(0),
        _ => s.trim().to_string(),
    }
}

pub fn yes(msg: &str) -> bool {
    matches!(prompt(&format!("{msg} [y/N]")).to_lowercase().as_str(), "y" | "yes" | "д" | "да")
}

pub fn pause() {
    let _ = prompt("press Enter...");
}

pub fn step(name: &str) {
    println!("\n{} {}", "[*]".bright_cyan().bold(), name.bold());
}

pub fn ok(msg: &str) {
    println!("{} {}", "[+]".green().bold(), msg);
}

pub fn warn(msg: &str) {
    println!("{} {}", "[!]".yellow().bold(), msg);
}

pub fn err(msg: &str) {
    println!("{} {}", "[x]".red().bold(), msg);
}

pub fn progress(msg: &str) {
    print!("\r    {}\x1b[K", msg.bright_black());
    let _ = io::stdout().flush();
}

pub fn progress_done() {
    print!("\r\x1b[K");
    let _ = io::stdout().flush();
}

fn fill(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

pub fn notify(title: &str, text: &str) -> std::thread::JoinHandle<()> {
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_LARGE_ICON, NIIF_WARNING, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, LoadIconW, IDI_WARNING};
    let title = title.to_string();
    let text = text.to_string();
    std::thread::spawn(move || unsafe {
        let class = crate::util::wide(std::ffi::OsStr::new("STATIC"));
        let hwnd = CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null());
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = rand::random::<u16>() as u32 + 1;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
        nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_WARNING);
        nid.dwInfoFlags = NIIF_WARNING | NIIF_LARGE_ICON;
        fill(&mut nid.szTip, &title);
        fill(&mut nid.szInfoTitle, &title);
        fill(&mut nid.szInfo, &text);
        Shell_NotifyIconW(NIM_ADD, &nid);
        std::thread::sleep(std::time::Duration::from_secs(12));
        Shell_NotifyIconW(NIM_DELETE, &nid);
        if !hwnd.is_null() {
            DestroyWindow(hwnd);
        }
    })
}

pub fn alarm(process: &str, details: &str) -> std::thread::JoinHandle<()> {
    let body = if details.is_empty() {
        format!("Malware found - {process}")
    } else {
        format!("Malware found - {process}\n{details}")
    };
    notify("Amn3zia Alarm !", &body)
}
