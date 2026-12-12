# AntiAmn3zia

Console anti-stealer for Windows, written in Rust. It scans the PC for infostealers and RATs, and can plant a honeypot of fake credential files to catch one in the act.

```
    ___          __  _ ___                   _____      _
   /   |  ____  / /_(_)   |  ____ ___  ____ |__  /___  (_)___ _
  / /| | / __ \/ __/ / /| | / __ `__ \/ __ \ /_ <_  / / / __ `/
 / ___ |/ / / / /_/ / ___ |/ / / / / / / / /__/ // /_/ / /_/ /
/_/  |_/_/ /_/\__/_/_/  |_/_/ /_/ /_/_/ /_/____//___/_/\__,_/

  1. scan pc for malwares ( stealer , rat )
  2. create a honeypot for malware
  3. remove honeypot / disable autostart
  4. check connections (live)
  5. settings
  0. exit
```

## Features

### 1. Scan

| Module | What it looks at |
| --- | --- |
| processes | unsigned binaries in user-writable folders, system names outside System32, images deleted while running, hollowing hosts (`RegAsm`, `MSBuild`, `AppLaunch`) with network activity |
| network | live TCP table with owning PID, RAT-typical ports, connections to known exfil hosts |
| dns | Windows DNS cache against a list of C2 / exfil domains (Telegram Bot API, Discord webhooks, tunnels, dynamic DNS, file hosts) |
| persistence | Run / RunOnce, Startup folder, services, Winlogon Shell and Userinit, AppInit_DLLs, IFEO debuggers |
| tasks | every task XML, tasks hidden from Task Scheduler (removed security descriptor, the Tarrask trick), short repeat intervals, names imitating updaters, and the files passed in task arguments |
| event logs | Defender detections and exclusions, PowerShell 4104, service installs, Sysmon DNS and network events, firewall log, hosts file |
| files | all fixed drives: stealer strings inside binaries, packed or obfuscated executables, dropper configs, stealer log folders, download origin from the Zone.Identifier stream |

Each finding carries a severity and the reasons behind it. A report is written to the Desktop as `.txt` and `.json`.

**Obfuscation check.** An unsigned executable whose code cannot be read is reported as
`obf -> maybe custom crypt for stealer / rat` at CRITICAL. Triggers: packer sections (UPX, MPRESS, ASPack, Themida, VMProtect, Enigma, ...), encrypted code sections (entropy >= 7.2), empty code sections filled by an unpacker stub, almost no readable strings, and .NET obfuscator markers (ConfuserEx, .NET Reactor, SmartAssembly, Babel).

**Dropper configs.** `.ini` / `.cfg` / `.conf` files in user-writable folders are checked for command hooks that make a legitimate application download and run an executable on its own events.

Findings of HIGH and above are acted on: the process is killed, its autostart entry (registry value or scheduled task) is deleted, and the file is moved to quarantine. A Windows notification `Amn3zia Alarm !` is raised with the process name and the reason.

### 2. Honeypot

Creates believable decoys and watches who opens them, 24/7:

- Telegram `tdata` (`key_datas`, `settings`, map files, `TDF$` headers)
- Chromium profiles: `Local State` with a fake `os_crypt` key, real SQLite `Login Data`, `Cookies`, `Web Data`, a MetaMask extension vault
- Exodus wallet (`seed.seco`, `storage.seco`, `passphrase.json`)

Decoys go to standard paths only when the real application is **not** installed, plus extra locations stealers sweep. Real user data is never touched, and everything created is recorded in a manifest so it can be removed again.

Monitoring uses the ETW kernel file provider when elevated, and falls back to handle polling otherwise. When a process reads a decoy: notification, log entry with PID, path, hash, command line and current connections, then kill and quarantine. Signed programs only raise an alert. Autostart (a logon scheduled task) is optional.

### 3. Live connections

Streams every new outbound connection as it appears:

```
13:33:27  149.154.175.55:443 (api.telegram.org)  -> ayugram.exe (13364)  -> maybe legit
```

Verdicts are `legit`, `maybe legit`, and `MALWARE C2`. A C2 verdict raises the alarm, kills the process and quarantines its binary. Logged to `connections_log.jsonl`.

## Process name

The program copies itself under a random 13-letter name and relaunches in a new console, so malware cannot find the defence by process name. It prints `starting...` and the new window takes over. The name changes every run. `svchost.exe` is available in settings, but note that this name outside System32 is itself a masquerade marker that antivirus may flag.

## Build

```
cargo build --release
```

Output: `target/release/AntiAmn3zia.exe`. Release builds request administrator rights through the manifest; ETW monitoring, hidden-task detection and full process visibility need them.

## Usage

Run the executable and pick from the menu, or use the flags:

| Flag | Effect |
| --- | --- |
| `--scan` | run a scan, print and save the report |
| `--dry` | with `--scan` or `--live`: report only, remove nothing |
| `--live` | live connection monitor |
| `--trap-bg` | run the honeypot in the background |
| `--remove` | remove decoys and the autostart task |

## Data locations

- `%ProgramData%\AntiAmn3zia\` — config, decoy manifest, quarantine, logs
- Quarantined files are stored XOR-ed with `0xA5` next to a `.json` describing where they came from, so they cannot run but can be restored
- Reports are saved to the Desktop

## Notes

- Scanning walks every fixed drive; expect a minute or so on a large disk.
- The IOC database (`data/iocs.json`) is embedded in encoded form, so the scanner's own signature strings do not sit in the binary in plain text and make antivirus heuristics mistake it for a stealer.
- Auto-removal is real. If you keep packed or obfuscated binaries of your own on the desktop, scan with `--dry` first.
- `examples/fake_stealer.rs` is a harmless test binary: it carries stealer-like strings and reads a file you point it at, for verifying the scanner and the trap.
