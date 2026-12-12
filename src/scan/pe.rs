use super::{signatures, Severity};
use crate::util;
use std::io::Read;
use std::path::Path;

pub const OBF_TAG: &str = "obf -> maybe custom crypt for stealer / rat";

const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", ".mpress1", ".mpress2", ".aspack", ".adata", "aspack", ".petite", ".nsp0", ".nsp1", ".nsp2",
    ".packed", "pec2", "pec2mo", ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", ".boom",
    ".ccg", "pebundle", "pepack", "fsg!", "kkrunchy", ".perplex", ".yp", "bydwing", ".spack", ".svkp", ".taz", ".pelock",
    ".rlpack", ".mew", "mew", ".neolite", ".neolit", "pecompact", ".gentee", ".obsidium", ".sforce3",
];
const NET_OBFUSCATORS: &[(&str, &str)] = &[
    ("ConfusedByAttribute", "ConfuserEx"),
    ("ConfuserEx", "ConfuserEx"),
    ("Eziriz", ".NET Reactor"),
    ("SmartAssembly.Attributes", "SmartAssembly"),
    ("BabelObfuscatorAttribute", "Babel"),
    ("ObfuscatedByGoliath", "Goliath"),
    ("CryptoObfuscator", "Crypto Obfuscator"),
    ("Xenocode", "Xenocode"),
    ("NETGuard", "NETGuard"),
    ("Agile.NET", "Agile.NET"),
    ("ObfuscatedByAgileDotNet", "Agile.NET"),
    ("DotNetPatcherObfuscator", "DNP"),
    ("BitHelix", "BitHelix"),
    ("Beds-Protector", "Beds Protector"),
];
const PROTECTORS: &[(&str, &str)] = &[
    ("VMProtect", "VMProtect"),
    ("Themida", "Themida"),
    ("WinLicense", "WinLicense"),
    ("Enigma protector", "Enigma"),
    ("Obsidium", "Obsidium"),
];

pub struct Section {
    pub name: String,
    pub vsize: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub chars: u32,
}

pub struct PeInfo {
    pub sections: Vec<Section>,
    pub is_dotnet: bool,
    pub import_dlls: usize,
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}

fn u32le(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

pub fn parse(d: &[u8]) -> Option<PeInfo> {
    if d.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = u32le(d, 0x3c)? as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let nsec = u16le(d, coff + 2)? as usize;
    let opt_size = u16le(d, coff + 16)? as usize;
    let opt = coff + 20;
    let is_64 = u16le(d, opt)? == 0x20b;
    let dd = opt + if is_64 { 112 } else { 96 };
    let ndd = u32le(d, dd - 4).unwrap_or(0) as usize;
    let dir = |i: usize| -> (u32, u32) {
        if i >= ndd {
            return (0, 0);
        }
        (u32le(d, dd + i * 8).unwrap_or(0), u32le(d, dd + i * 8 + 4).unwrap_or(0))
    };

    let mut sections = Vec::new();
    let st = opt + opt_size;
    for i in 0..nsec.min(96) {
        let o = st + i * 40;
        let raw_name = d.get(o..o + 8)?;
        let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').to_string();
        sections.push(Section {
            name,
            vsize: u32le(d, o + 8)?,
            raw_size: u32le(d, o + 16)?,
            raw_ptr: u32le(d, o + 20)?,
            chars: u32le(d, o + 36)?,
        });
    }

    let (irva, isize) = dir(1);
    let import_dlls = count_imports(d, st, nsec.min(96), irva, isize);
    let (crva, _) = dir(14);
    Some(PeInfo { sections, is_dotnet: crva != 0, import_dlls })
}

fn count_imports(d: &[u8], st: usize, nsec: usize, rva: u32, size: u32) -> usize {
    if rva == 0 || size == 0 {
        return 0;
    }
    let mut off = None;
    for i in 0..nsec {
        let o = st + i * 40;
        let (Some(vs), Some(va), Some(rs), Some(rp)) = (u32le(d, o + 8), u32le(d, o + 12), u32le(d, o + 16), u32le(d, o + 20)) else { continue };
        if rva >= va && rva < va + vs.max(rs) {
            off = Some((rva - va + rp) as usize);
            break;
        }
    }
    let Some(mut o) = off else { return 0 };
    let mut n = 0;
    while n < 512 {
        let Some(chunk) = d.get(o..o + 20) else { break };
        if chunk.iter().all(|&b| b == 0) {
            break;
        }
        n += 1;
        o += 20;
    }
    n
}

pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut c = [0u64; 256];
    for &x in b {
        c[x as usize] += 1;
    }
    let n = b.len() as f64;
    c.iter().filter(|&&k| k > 0).map(|&k| {
        let p = k as f64 / n;
        -p * p.log2()
    }).sum()
}

fn readable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 1.0;
    }
    let mut good = 0usize;
    let mut run = 0usize;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let wide = i + 1 < b.len() && b[i + 1] == 0 && (0x20..0x7f).contains(&c);
        if (0x20..0x7f).contains(&c) {
            run += 1;
        } else if c != 0 || !wide {
            if run >= 6 {
                good += run;
            }
            run = 0;
        }
        i += 1;
    }
    if run >= 6 {
        good += run;
    }
    good as f64 / b.len() as f64
}

fn contains(hay: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    hay.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

pub fn obf_reasons(d: &[u8]) -> Vec<String> {
    let Some(pe) = parse(d) else { return Vec::new() };
    let mut out = Vec::new();

    for s in &pe.sections {
        let n = s.name.to_lowercase();
        if PACKER_SECTIONS.contains(&n.as_str()) {
            out.push(format!("packer section '{}'", s.name));
        }
    }

    let mut sec_bytes: Vec<u8> = Vec::new();
    for s in &pe.sections {
        let exec = s.chars & 0x2000_0000 != 0 || s.chars & 0x20 != 0;
        let start = s.raw_ptr as usize;
        let end = (start + s.raw_size as usize).min(d.len());
        if exec && s.raw_size == 0 && s.vsize > 0x1000 && s.name != ".textbss" {
            out.push(format!("empty code section '{}' filled at runtime (unpacker stub)", s.name));
        }
        if start >= end {
            continue;
        }
        let raw = &d[start..end];
        sec_bytes.extend_from_slice(raw);
        if exec && raw.len() >= 4096 {
            let e = entropy(raw);
            if e >= 7.2 {
                out.push(format!("encrypted/packed code section '{}' (entropy {e:.2})", s.name));
            }
        }
    }

    if sec_bytes.len() >= 200 * 1024 {
        let e = entropy(&sec_bytes);
        let r = readable_ratio(&sec_bytes);
        if e >= 7.0 && r < 0.03 {
            out.push(format!("unreadable code: entropy {e:.2}, only {:.1}% readable strings", r * 100.0));
        }
    }

    if pe.is_dotnet {
        for (m, name) in NET_OBFUSCATORS {
            if contains(d, m) {
                out.push(format!(".NET obfuscator {name}"));
                break;
            }
        }
    }
    if !out.is_empty() {
        for (m, name) in PROTECTORS {
            if contains(d, m) {
                out.push(format!("protector/crypter {name}"));
                break;
            }
        }
    }

    if !pe.is_dotnet && pe.import_dlls <= 1 && sec_bytes.len() > 50 * 1024 && !out.is_empty() {
        out.push(format!("almost no imports ({} dll) - API resolved at runtime", pe.import_dlls));
    }
    out
}

pub fn exe_findings(p: &Path) -> Vec<(Severity, String)> {
    let mut out = Vec::new();
    let Ok(f) = std::fs::File::open(p) else { return out };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 || len > signatures::MAX_SCAN {
        return out;
    }
    let mut d = Vec::with_capacity(len as usize);
    if f.take(signatures::MAX_SCAN).read_to_end(&mut d).is_err() {
        return out;
    }
    let cats = signatures::scan_bytes(&d);
    if let Some(s) = signatures::severity_for(&cats) {
        out.push((s, format!("stealer strings inside binary: {}", cats.iter().cloned().collect::<Vec<_>>().join(", "))));
    }
    let obf = obf_reasons(&d);
    if !obf.is_empty() {
        out.push((Severity::Critical, format!("{OBF_TAG} ({})", obf.join("; "))));
    }
    if !out.is_empty() && util::is_signed(p) {
        out.clear();
    }
    out
}
