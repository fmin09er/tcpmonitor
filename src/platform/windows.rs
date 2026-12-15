//! Windows collectors: `GetExtendedTcpTable` / `GetExtendedUdpTable` from the IP Helper API
//! and SetupAPI device enumeration.

use crate::model::{Device, Protocol, RawSocket, TcpState};
use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_ALLCLASSES, DIGCF_PRESENT, SETUP_DI_REGISTRY_PROPERTY, SP_DEVINFO_DATA, SPDRP_CLASS,
    SPDRP_DEVICEDESC, SPDRP_ENUMERATOR_NAME, SPDRP_FRIENDLYNAME, SPDRP_MFG,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
    SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn sockets() -> Result<Vec<RawSocket>> {
    let mut out = Vec::with_capacity(512);
    tcp4(&mut out)?;
    tcp6(&mut out)?;
    udp4(&mut out)?;
    udp6(&mut out)?;
    Ok(out)
}

/// Calls one of the `GetExtended*Table` functions with a growing buffer and returns the raw
/// table bytes. The buffer is `u64` backed so the table header is correctly aligned.
fn fetch_table(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Result<Vec<u64>> {
    let mut size: u32 = 16 * 1024;
    for _ in 0..8 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc = call(buf.as_mut_ptr().cast(), &mut size);
        if rc == NO_ERROR {
            return Ok(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            bail!("IP Helper call failed with Win32 error {rc}");
        }
        // The table can grow between the two calls; add some headroom.
        size = size.saturating_add(4096);
    }
    bail!("socket table kept growing, giving up")
}

/// Interprets the table buffer as `{ dwNumEntries: u32, table: [Row; N] }`.
unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
    unsafe {
        let base = buf.as_ptr() as *const u8;
        let n = *(base as *const u32) as usize;
        // The rows start at the first offset after the u32 count that satisfies T's alignment.
        let align = core::mem::align_of::<T>().max(4);
        let first = base.add(align.max(4)) as *const T;
        let max = (buf.len() * 8 - align) / core::mem::size_of::<T>();
        std::slice::from_raw_parts(first, n.min(max)).to_vec()
    }
}

fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn v4(addr: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes()))
}

fn v6(addr: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(addr))
}

fn tcp_state(s: u32) -> TcpState {
    match s {
        1 => TcpState::Closed,
        2 => TcpState::Listen,
        3 => TcpState::SynSent,
        4 => TcpState::SynReceived,
        5 => TcpState::Established,
        6 => TcpState::FinWait1,
        7 => TcpState::FinWait2,
        8 => TcpState::CloseWait,
        9 => TcpState::Closing,
        10 => TcpState::LastAck,
        11 => TcpState::TimeWait,
        12 => TcpState::DeleteTcb,
        _ => TcpState::Unknown,
    }
}

fn tcp_remote(state: TcpState, ip: IpAddr, p: u16) -> Option<SocketAddr> {
    if state == TcpState::Listen {
        None
    } else {
        Some(SocketAddr::new(ip, p))
    }
}

fn tcp4(out: &mut Vec<RawSocket>) -> Result<()> {
    let buf = fetch_table(|p, s| unsafe {
        GetExtendedTcpTable(p, s, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&buf) } {
        let state = tcp_state(r.dwState);
        out.push(RawSocket {
            protocol: Protocol::Tcp,
            local: SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort)),
            remote: tcp_remote(state, v4(r.dwRemoteAddr), port(r.dwRemotePort)),
            state,
            pid: r.dwOwningPid,
        });
    }
    Ok(())
}

fn tcp6(out: &mut Vec<RawSocket>) -> Result<()> {
    let buf = fetch_table(|p, s| unsafe {
        GetExtendedTcpTable(p, s, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&buf) } {
        let state = tcp_state(r.dwState);
        out.push(RawSocket {
            protocol: Protocol::Tcp,
            local: SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort)),
            remote: tcp_remote(state, v6(r.ucRemoteAddr), port(r.dwRemotePort)),
            state,
            pid: r.dwOwningPid,
        });
    }
    Ok(())
}

fn udp4(out: &mut Vec<RawSocket>) -> Result<()> {
    let buf = fetch_table(|p, s| unsafe {
        GetExtendedUdpTable(p, s, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    for r in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&buf) } {
        out.push(RawSocket {
            protocol: Protocol::Udp,
            local: SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort)),
            remote: None,
            state: TcpState::Bound,
            pid: r.dwOwningPid,
        });
    }
    Ok(())
}

fn udp6(out: &mut Vec<RawSocket>) -> Result<()> {
    let buf = fetch_table(|p, s| unsafe {
        GetExtendedUdpTable(p, s, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    for r in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&buf) } {
        out.push(RawSocket {
            protocol: Protocol::Udp,
            local: SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort)),
            remote: None,
            state: TcpState::Bound,
            pid: r.dwOwningPid,
        });
    }
    Ok(())
}

pub fn devices() -> Result<Vec<Device>> {
    let mut out = Vec::new();
    unsafe {
        let set = SetupDiGetClassDevsW(
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        );
        if set == -1 {
            bail!("SetupDiGetClassDevsW failed");
        }
        let mut index = 0u32;
        loop {
            let mut data: SP_DEVINFO_DATA = core::mem::zeroed();
            data.cbSize = core::mem::size_of::<SP_DEVINFO_DATA>() as u32;
            if SetupDiEnumDeviceInfo(set, index, &mut data) == 0 {
                break;
            }
            index += 1;

            let mut id_buf = [0u16; 512];
            let mut needed = 0u32;
            let instance_id = if SetupDiGetDeviceInstanceIdW(
                set,
                &data,
                id_buf.as_mut_ptr(),
                id_buf.len() as u32,
                &mut needed,
            ) != 0
            {
                wide_to_string(&id_buf)
            } else {
                continue;
            };

            let prop = |p: SETUP_DI_REGISTRY_PROPERTY| -> String {
                let mut buf = [0u8; 1024];
                let mut ty = 0u32;
                let mut req = 0u32;
                if SetupDiGetDeviceRegistryPropertyW(
                    set,
                    &data,
                    p,
                    &mut ty,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut req,
                ) != 0
                {
                    let wide: Vec<u16> = buf
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    wide_to_string(&wide)
                } else {
                    String::new()
                }
            };

            let friendly = prop(SPDRP_FRIENDLYNAME);
            let name = if friendly.is_empty() {
                prop(SPDRP_DEVICEDESC)
            } else {
                friendly
            };
            out.push(Device {
                instance_id,
                name,
                class: prop(SPDRP_CLASS),
                manufacturer: prop(SPDRP_MFG),
                bus: prop(SPDRP_ENUMERATOR_NAME),
            });
        }
        SetupDiDestroyDeviceInfoList(set);
    }
    Ok(out)
}

fn wide_to_string(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = core::mem::zeroed();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            core::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}
