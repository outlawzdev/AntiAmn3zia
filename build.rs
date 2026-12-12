use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};
use std::{env, fs, path::Path};

const IOC_KEY: &[u8] = b"AntiAmn3zia::ioc::v1";

fn main() {
    println!("cargo:rerun-if-changed=data/iocs.json");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let level = if env::var("PROFILE").as_deref() == Ok("release") {
            ExecutionLevel::RequireAdministrator
        } else {
            ExecutionLevel::AsInvoker
        };
        embed_manifest(new_manifest("AntiAmn3zia").requested_execution_level(level))
            .expect("unable to embed manifest");
    }

    let raw = fs::read("data/iocs.json").expect("data/iocs.json missing");
    let _: serde_json_check::Value = serde_json_check::parse(&raw);
    let encoded: Vec<u8> = raw
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ IOC_KEY[i % IOC_KEY.len()] ^ (i as u8).wrapping_mul(31))
        .collect();
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("iocs.bin");
    fs::write(out, encoded).unwrap();
}

mod serde_json_check {
    pub struct Value;
    pub fn parse(raw: &[u8]) -> Value {
        let s = std::str::from_utf8(raw).expect("iocs.json must be UTF-8");
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        for c in s.chars() {
            if in_str {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                '"' => in_str = true,
                '{' | '[' => depth += 1,
                '}' | ']' => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0, "iocs.json: unbalanced brackets");
        }
        assert!(depth == 0 && !in_str, "iocs.json: unbalanced brackets/quotes");
        Value
    }
}
