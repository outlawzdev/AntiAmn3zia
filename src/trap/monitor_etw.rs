use crate::util;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, UserTrace};
use ferrisetw::EventRecord;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

const KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
const KW_CREATE: u64 = 0x80;
const KW_CREATE_NEW: u64 = 0x1000;

pub fn dos_to_device() -> HashMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut m = HashMap::new();
    for c in b'A'..=b'Z' {
        let drive = format!("{}:", c as char);
        let w = util::wide(std::ffi::OsStr::new(&drive));
        let mut buf = vec![0u16; 1024];
        let n = unsafe { QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let end = buf.iter().position(|&x| x == 0).unwrap_or(0);
            let dev = String::from_utf16_lossy(&buf[..end]).to_lowercase();
            m.insert(drive.to_lowercase(), dev);
        }
    }
    m
}

pub fn device_path(p: &Path, map: &HashMap<String, String>) -> Option<String> {
    let l = util::lower(p);
    let drive = l.get(..2)?;
    let dev = map.get(drive)?;
    Some(format!("{dev}{}", &l[2..]))
}

pub fn start<F>(files: &[String], trace_name: &str, on_hit: F) -> Result<UserTrace, String>
where
    F: Fn(u32, String) + Send + Sync + 'static,
{
    let map = dos_to_device();
    let watch: HashSet<String> = files.iter().filter_map(|f| device_path(Path::new(f), &map)).collect();
    if watch.is_empty() {
        return Err("no decoy files to watch".into());
    }
    let watch = Arc::new(watch);
    let me = std::process::id();

    let cb = move |record: &EventRecord, locator: &SchemaLocator| {
        let id = record.event_id();
        if id != 12 && id != 30 {
            return;
        }
        let pid = record.process_id();
        if pid == me || pid <= 4 {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else { return };
        let parser = Parser::create(record, &schema);
        let Ok(name) = parser.try_parse::<String>("FileName") else { return };
        let l = name.to_lowercase();
        if watch.contains(&l) {
            on_hit(pid, name);
        }
    };

    let provider = Provider::by_guid(KERNEL_FILE)
        .any(KW_CREATE | KW_CREATE_NEW)
        .add_filter(EventFilter::ByEventIds(vec![12, 30]))
        .add_callback(cb)
        .build();

    let _ = stop_trace_by_name(trace_name);
    UserTrace::new()
        .named(trace_name.to_string())
        .enable(provider)
        .start_and_process()
        .map_err(|e| format!("{e:?}"))
}
