use crate::scan::dns::{self, DnsCache};
use crate::scan::network::{self, Conn};
use crate::scan::processes::{describe_pid, truncate};
use crate::scan::{pe, Severity};
use crate::{ui, util};
use colored::Colorize;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOLLOW: &[&str] = &[
    "regasm.exe", "regsvcs.exe", "applaunch.exe", "installutil.exe", "msbuild.exe", "aspnet_compiler.exe", "caspol.exe",
    "addinprocess.exe", "addinprocess32.exe", "vbc.exe", "cvtres.exe", "jsc.exe", "ilasm.exe",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Legit,
    Maybe,
    C2,
}

#[derive(Clone)]
struct ProcEval {
    name: String,
    exe: Option<PathBuf>,
    signed: bool,
    trusted: bool,
    risky: bool,
    own: bool,
    bad: Vec<(Severity, String)>,
}

struct Ctx {
    procs: HashMap<u32, ProcEval>,
    exe_cache: HashMap<String, (bool, Vec<(Severity, String)>)>,
    acted: HashSet<u32>,
}

impl Ctx {
    fn eval(&mut self, pid: u32) -> ProcEval {
        if let Some(p) = self.procs.get(&pid) {
            return p.clone();
        }
        let (name, exe) = match describe_pid(pid) {
            Some((n, e, _, _)) => (n, e.filter(|x| x.is_absolute())),
            None => (if pid == 4 { "system".into() } else { "?".into() }, None),
        };
        let (signed, trusted, risky, own, bad) = match &exe {
            Some(e) => {
                let key = util::lower(e);
                let trusted = util::trusted_location(e);
                let own = util::is_own_path(e);
                let (signed, bad) = self
                    .exe_cache
                    .entry(key)
                    .or_insert_with(|| {
                        let signed = e.is_file() && !trusted && util::is_signed(e);
                        let bad = if !trusted && !signed && !own { pe::exe_findings(e) } else { Vec::new() };
                        (signed, bad)
                    })
                    .clone();
                (signed, trusted, util::in_risky_location(e), own, bad)
            }
            None => (false, false, false, false, Vec::new()),
        };
        let ev = ProcEval { name, exe, signed, trusted, risky, own, bad };
        self.procs.insert(pid, ev.clone());
        ev
    }
}

fn classify(c: &Conn, p: &ProcEval, domains: &[String]) -> (Verdict, Vec<String>) {
    let iocs = util::iocs();
    let mut why = Vec::new();
    if p.own {
        return (Verdict::Legit, vec!["AntiAmn3zia".into()]);
    }
    if c.pid <= 4 {
        return (Verdict::Legit, vec!["windows kernel".into()]);
    }
    let allowed = iocs.allowed_net_procs.iter().any(|a| a == &p.name) && (p.trusted || p.signed);
    let mut v = Verdict::Legit;
    let raise = |to: Verdict, r: String, v: &mut Verdict, why: &mut Vec<String>| {
        if to == Verdict::C2 || (*v == Verdict::Legit && to == Verdict::Maybe) {
            *v = to;
        }
        why.push(r);
    };

    for (s, r) in &p.bad {
        if *s >= Severity::High {
            raise(Verdict::C2, format!("binary flagged: {}", truncate(r, 140)), &mut v, &mut why);
        } else {
            raise(Verdict::Maybe, format!("binary: {}", truncate(r, 140)), &mut v, &mut why);
        }
    }
    if let Some(d) = domains.iter().find_map(|n| util::match_c2(n)) {
        if !allowed {
            let to = if Severity::parse(&d.sev) >= Severity::High { Verdict::C2 } else { Verdict::Maybe };
            raise(to, d.why.clone(), &mut v, &mut why);
        }
    }
    if HOLLOW.contains(&p.name.as_str()) {
        raise(Verdict::C2, format!("{} should never talk to internet (process hollowing host)", p.name), &mut v, &mut why);
    }
    let rat_port = iocs.rat_ports.contains(&c.remote_port);
    if let Some(e) = &p.exe {
        if !e.exists() && p.risky {
            raise(Verdict::C2, "running from deleted file (self-delete)".into(), &mut v, &mut why);
        }
        if rat_port && p.risky && !p.signed {
            raise(Verdict::C2, format!("unsigned user-folder program on RAT port {}", c.remote_port), &mut v, &mut why);
        } else if rat_port && !(p.trusted || p.signed) {
            raise(Verdict::Maybe, format!("RAT-typical port {}", c.remote_port), &mut v, &mut why);
        }
        if p.risky && !p.signed {
            raise(Verdict::Maybe, "unsigned program from user folder".into(), &mut v, &mut why);
        } else if !p.signed && !p.trusted {
            raise(Verdict::Maybe, "unsigned".into(), &mut v, &mut why);
        }
    } else if !iocs.system_names.contains(&p.name) && !iocs.allowed_net_procs.contains(&p.name) {
        raise(Verdict::Maybe, "path hidden - run as admin to verify".into(), &mut v, &mut why);
    }
    if v == Verdict::Legit && why.is_empty() {
        why.push(if p.trusted { "windows / program files".into() } else if p.signed { "signed".into() } else { "system".into() });
    }
    (v, why)
}

fn label(v: Verdict) -> colored::ColoredString {
    match v {
        Verdict::Legit => "legit".green().bold(),
        Verdict::Maybe => "maybe legit".yellow().bold(),
        Verdict::C2 => "MALWARE C2".on_red().white().bold(),
    }
}

fn respond(pid: u32, p: &ProcEval, target: &str, why: &[String]) -> String {
    ui::alarm(&format!("{} (pid {pid})", p.name), &format!("C2 connection {target}\nkilling..."));
    let mut res = Vec::new();
    res.push(if util::kill_pid(pid) { "killed".to_string() } else { "kill failed".to_string() });
    if let Some(e) = &p.exe {
        if e.is_file() && !p.trusted && !p.own {
            std::thread::sleep(Duration::from_millis(300));
            match util::quarantine_file(e, &format!("C2 connection {target}")) {
                Ok(_) => res.push("exe removed".into()),
                Err(err) => res.push(format!("remove failed: {err}")),
            }
        }
    }
    let rec = serde_json::json!({
        "time": chrono::Local::now().to_rfc3339(),
        "pid": pid,
        "name": p.name,
        "exe": p.exe.as_ref().map(|e| e.to_string_lossy().into_owned()),
        "target": target,
        "reasons": why,
        "result": res.join(", "),
    });
    crate::config::ensure_home();
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(util::home_dir().join("connections_log.jsonl")) {
        let _ = writeln!(f, "{rec}");
    }
    res.join(", ")
}

pub fn run() {
    ui::clear();
    ui::banner();
    ui::step("check connections (live)");
    println!("    {}  ->  {}  ->  {} / {} / {}", "ip:port (domain)".bright_black(), "name.exe".bright_black(), label(Verdict::Legit), label(Verdict::Maybe), label(Verdict::C2));
    println!("    {}\n", "press Enter to stop".bright_black());
    if !util::is_admin() {
        ui::warn("no admin: paths of system/elevated processes are hidden and DNS cache may be empty");
    }

    let dry = std::env::args().any(|a| a == "--dry");
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    std::thread::spawn(move || {
        let mut l = String::new();
        let _ = std::io::stdin().read_line(&mut l);
        s2.store(true, Ordering::SeqCst);
    });

    let mut ctx = Ctx { procs: HashMap::new(), exe_cache: HashMap::new(), acted: HashSet::new() };
    let mut seen: HashSet<(u32, IpAddr, u16)> = HashSet::new();
    let mut dns_cache: DnsCache = dns::cache();
    let mut dns_at = Instant::now();
    let mut alive: HashSet<u32> = HashSet::new();
    let (mut n_legit, mut n_maybe, mut n_c2) = (0u32, 0u32, 0u32);

    while !stop.load(Ordering::SeqCst) {
        let conns: Vec<Conn> = network::tcp_connections().into_iter().filter(|c| c.is_outbound_active()).collect();
        let fresh: Vec<&Conn> = conns.iter().filter(|c| seen.insert((c.pid, c.remote, c.remote_port))).collect();
        if fresh.iter().any(|c| !dns_cache.by_ip.contains_key(&c.remote)) && dns_at.elapsed() > Duration::from_secs(3) {
            dns_cache = dns::cache();
            dns_at = Instant::now();
        }
        let now_pids: HashSet<u32> = conns.iter().map(|c| c.pid).collect();
        for pid in alive.difference(&now_pids) {
            ctx.procs.remove(pid);
        }
        alive = now_pids;

        for c in fresh {
            let p = ctx.eval(c.pid);
            let domains = dns_cache.domains_for(&c.remote);
            let (v, why) = classify(c, &p, &domains);
            let target = if domains.is_empty() {
                format!("{}:{}", c.remote, c.remote_port)
            } else {
                format!("{}:{} ({})", c.remote, c.remote_port, truncate(&domains.join(", "), 50))
            };
            let t = chrono::Local::now().format("%H:%M:%S");
            println!(
                "{}  {:<62} -> {:<26} -> {}",
                t.to_string().bright_black(),
                target,
                format!("{} ({})", truncate(&p.name, 18), c.pid),
                label(v)
            );
            match v {
                Verdict::Legit => n_legit += 1,
                Verdict::Maybe => {
                    n_maybe += 1;
                    println!("          {}", why.join("; ").yellow());
                }
                Verdict::C2 => {
                    n_c2 += 1;
                    println!("          {}", why.join("; ").red().bold());
                    if let Some(e) = &p.exe {
                        println!("          {}", e.display().to_string().red());
                    }
                    if !dry && ctx.acted.insert(c.pid) {
                        let res = respond(c.pid, &p, &target, &why);
                        println!("          {} {}", " Amn3zia Alarm ! ".on_red().white().bold(), res.red().bold());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(700));
    }
    println!(
        "\n  connections: {} legit, {} maybe legit, {} malware c2",
        n_legit.to_string().green(),
        n_maybe.to_string().yellow(),
        n_c2.to_string().red().bold()
    );
}
