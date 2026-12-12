use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};

#[derive(Debug, Clone)]
pub struct Conn {
    pub pid: u32,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub state: u32,
}

pub const STATE_LISTEN: u32 = 2;
pub const STATE_SYN_SENT: u32 = 3;
pub const STATE_ESTAB: u32 = 5;

impl Conn {
    pub fn is_outbound_active(&self) -> bool {
        (self.state == STATE_ESTAB || self.state == STATE_SYN_SENT) && is_public(&self.remote)
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            STATE_LISTEN => "LISTEN",
            STATE_SYN_SENT => "SYN_SENT",
            STATE_ESTAB => "ESTABLISHED",
            _ => "OTHER",
        }
    }
}

pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast())
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn table(af: u32) -> Vec<u8> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0);
    }
    for _ in 0..4 {
        size += 4096;
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if rc == 0 {
            return buf;
        }
    }
    Vec::new()
}

fn port(p: u32) -> u16 {
    u16::from_be((p & 0xffff) as u16)
}

pub fn tcp_connections() -> Vec<Conn> {
    let mut out = Vec::new();

    let b4 = table(2);
    if b4.len() >= 4 {
        let n = u32::from_ne_bytes(b4[0..4].try_into().unwrap()) as usize;
        let sz = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..n {
            let off = 4 + i * sz;
            if off + sz > b4.len() {
                break;
            }
            let r: MIB_TCPROW_OWNER_PID = unsafe { std::ptr::read_unaligned(b4[off..].as_ptr() as *const _) };
            out.push(Conn {
                pid: r.dwOwningPid,
                remote: IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),
                remote_port: port(r.dwRemotePort),
                state: r.dwState,
            });
        }
    }

    let b6 = table(23);
    if b6.len() >= 4 {
        let n = u32::from_ne_bytes(b6[0..4].try_into().unwrap()) as usize;
        let sz = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        for i in 0..n {
            let off = 4 + i * sz;
            if off + sz > b6.len() {
                break;
            }
            let r: MIB_TCP6ROW_OWNER_PID = unsafe { std::ptr::read_unaligned(b6[off..].as_ptr() as *const _) };
            let v6 = Ipv6Addr::from(r.ucRemoteAddr);
            let remote = match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            };
            out.push(Conn {
                pid: r.dwOwningPid,
                remote,
                remote_port: port(r.dwRemotePort),
                state: r.dwState,
            });
        }
    }
    out
}
