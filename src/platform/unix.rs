//! Development fallback for Linux: reads `/proc/net/{tcp,tcp6,udp,udp6}` and maps socket
//! inodes to processes through `/proc/<pid>/fd`. Devices come from `/sys/bus/usb/devices`.
//! On other non-Windows systems everything returns an empty list.

use crate::model::{Device, Protocol, RawSocket, TcpState};
use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub fn sockets() -> Result<Vec<RawSocket>> {
    let owners = inode_owners();
    let mut out = Vec::new();
    for (file, proto, v6) in [
        ("/proc/net/tcp", Protocol::Tcp, false),
        ("/proc/net/tcp6", Protocol::Tcp, true),
        ("/proc/net/udp", Protocol::Udp, false),
        ("/proc/net/udp6", Protocol::Udp, true),
    ] {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            if let Some(s) = parse_line(line, proto, v6, &owners) {
                out.push(s);
            }
        }
    }
    Ok(out)
}

fn parse_line(
    line: &str,
    proto: Protocol,
    v6: bool,
    owners: &HashMap<u64, u32>,
) -> Option<RawSocket> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 {
        return None;
    }
    let local = parse_addr(f[1], v6)?;
    let remote = parse_addr(f[2], v6)?;
    let st = u8::from_str_radix(f[3], 16).ok()?;
    let inode: u64 = f[9].parse().ok()?;
    let state = if proto == Protocol::Udp {
        TcpState::Bound
    } else {
        match st {
            1 => TcpState::Established,
            2 => TcpState::SynSent,
            3 => TcpState::SynReceived,
            4 => TcpState::FinWait1,
            5 => TcpState::FinWait2,
            6 => TcpState::TimeWait,
            7 => TcpState::Closed,
            8 => TcpState::CloseWait,
            9 => TcpState::LastAck,
            10 => TcpState::Listen,
            11 => TcpState::Closing,
            _ => TcpState::Unknown,
        }
    };
    let remote = if remote.port() == 0 && remote.ip().is_unspecified() {
        None
    } else {
        Some(remote)
    };
    Some(RawSocket {
        protocol: proto,
        local,
        remote: if state == TcpState::Listen {
            None
        } else {
            remote
        },
        state,
        pid: owners.get(&inode).copied().unwrap_or(0),
    })
}

fn parse_addr(s: &str, v6: bool) -> Option<SocketAddr> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = if v6 {
        let mut b = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok()?;
            b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(b))
    } else {
        let w = u32::from_str_radix(a, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(w.to_ne_bytes()))
    };
    Some(SocketAddr::new(ip, port))
}

fn inode_owners() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(dir) = fs::read_dir("/proc") else {
        return map;
    };
    for e in dir.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[")
                    && let Ok(inode) = rest.trim_end_matches(']').parse()
                {
                    map.insert(inode, pid);
                }
            }
        }
    }
    map
}

pub fn devices() -> Result<Vec<Device>> {
    let mut out = Vec::new();
    let Ok(dir) = fs::read_dir("/sys/bus/usb/devices") else {
        return Ok(out);
    };
    for e in dir.flatten() {
        let p = e.path();
        let read = |n: &str| {
            fs::read_to_string(p.join(n))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let vid = read("idVendor");
        if vid.is_empty() {
            continue;
        }
        let pid = read("idProduct");
        let serial = read("serial");
        let product = read("product");
        out.push(Device {
            instance_id: format!(
                "USB\\VID_{vid}&PID_{pid}\\{}",
                if serial.is_empty() {
                    e.file_name().to_string_lossy().to_string()
                } else {
                    serial
                }
            ),
            name: if product.is_empty() {
                format!("USB device {vid}:{pid}")
            } else {
                product
            },
            class: read("bDeviceClass"),
            manufacturer: read("manufacturer"),
            bus: "USB".into(),
        });
    }
    Ok(out)
}

pub fn is_elevated() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_line() {
        let line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
        let s = parse_line(line, Protocol::Tcp, false, &HashMap::from([(12345, 42)])).unwrap();
        assert_eq!(s.local, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(s.state, TcpState::Listen);
        assert_eq!(s.remote, None);
        assert_eq!(s.pid, 42);
    }
}
