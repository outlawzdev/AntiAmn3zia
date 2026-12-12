use crate::util;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub const MAX_SCAN: u64 = 50 * 1024 * 1024;

struct Engine {
    ac: AhoCorasick,
    cat: Vec<String>,
}

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| {
        let mut pats: Vec<Vec<u8>> = Vec::new();
        let mut cat = Vec::new();
        for (c, list) in &util::iocs().sig_categories {
            for p in list {
                pats.push(p.as_bytes().to_vec());
                cat.push(c.clone());
                let w: Vec<u8> = p.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                pats.push(w);
                cat.push(c.clone());
            }
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&pats)
            .expect("aho-corasick");
        Engine { ac, cat }
    })
}

pub fn scan_bytes(data: &[u8]) -> BTreeSet<String> {
    let e = engine();
    let mut hit = BTreeSet::new();
    for m in e.ac.find_overlapping_iter(data) {
        hit.insert(e.cat[m.pattern().as_usize()].clone());
    }
    hit
}

pub fn severity_for(cats: &BTreeSet<String>) -> Option<super::Severity> {
    use super::Severity::*;
    let strong = ["telegram", "browser_creds", "crypto_wallets", "exfil", "discord_tokens"];
    let s = cats.iter().filter(|c| strong.contains(&c.as_str())).count();
    let pivot = cats.contains("exfil") || cats.contains("telegram") || cats.contains("discord_tokens");
    match s {
        s if s >= 4 => Some(Critical),
        3 if pivot => Some(High),
        3 => Some(Medium),
        2 if pivot => Some(Medium),
        _ => None,
    }
}
