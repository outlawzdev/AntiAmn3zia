use crate::util;
use std::time::Duration;
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_PROCESS_INFO,
};

pub fn run<F>(files: &[String], on_hit: F) -> !
where
    F: Fn(u32, String),
{
    let me = std::process::id();
    let wides: Vec<Vec<u16>> = files.iter().map(|f| util::wide(std::ffi::OsStr::new(f))).collect();
    let ptrs: Vec<*const u16> = wides.iter().map(|w| w.as_ptr()).collect();
    loop {
        unsafe {
            let mut session: u32 = 0;
            let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
            if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            for chunk in ptrs.chunks(64) {
                RmRegisterResources(session, chunk.len() as u32, chunk.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null());
            }
            for _ in 0..400 {
                let mut needed = 0u32;
                let mut count = 16u32;
                let mut info: [RM_PROCESS_INFO; 16] = std::mem::zeroed();
                let mut reasons = 0u32;
                let rc = RmGetList(session, &mut needed, &mut count, info.as_mut_ptr(), &mut reasons);
                if rc == 0 || rc == 234 {
                    for i in info.iter().take(count.min(16) as usize) {
                        let pid = i.Process.dwProcessId;
                        if pid != 0 && pid != me {
                            on_hit(pid, String::from("(decoy file handle)"));
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            RmEndSession(session);
        }
    }
}
