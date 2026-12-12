mod config;
mod launcher;
mod live;
mod scan;
mod trap;
mod ui;
mod util;

use colored::Colorize;
use config::{Config, NameMode};

fn main() {
    ui::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x == a);

    if has("--trap-bg") {
        launcher::relaunch(&["--trap-run"], true);
    }
    if has("--trap-run") {
        trap::run_background();
        return;
    }
    if has("--remove") {
        trap::remove_all();
        return;
    }
    if has("--live") {
        launcher::set_title();
        live::run();
        return;
    }
    if has("--scan") {
        launcher::set_title();
        scan::run(false);
        return;
    }
    if has("--child") || has("--no-relaunch") {
        launcher::set_title();
        interactive();
        return;
    }

    println!("starting...");
    launcher::relaunch(&["--child"], false);
}

fn interactive() {
    loop {
        ui::clear();
        ui::banner();
        ui::menu();
        match ui::prompt("select").as_str() {
            "1" => {
                scan::run(true);
                ui::pause();
            }
            "2" => trap::setup_interactive(),
            "3" => {
                trap::remove_all();
                ui::pause();
            }
            "4" => {
                live::run();
                ui::pause();
            }
            "5" => settings(),
            "0" | "q" | "exit" => break,
            _ => {}
        }
    }
}

fn settings() {
    let mut cfg = Config::load();
    println!();
    let mode = match cfg.name_mode {
        NameMode::Random => "random 13 letters",
        NameMode::Svchost => "svchost.exe",
    };
    println!("  process name: {}", mode.bright_cyan());
    println!("  1. random");
    println!("  2. svchost.exe");
    match ui::prompt("select").as_str() {
        "1" => cfg.name_mode = NameMode::Random,
        "2" => {
            ui::warn("svchost.exe outside System32 is a known masquerade marker - Defender may flag it");
            cfg.name_mode = NameMode::Svchost;
        }
        _ => return,
    }
    cfg.save();
    ui::ok("saved, applies on next start");
    ui::pause();
}
