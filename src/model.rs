//! Core data types shared by the collectors, the monitor engine, the logger and the GUI.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        })
    }
}

/// TCP state as reported by the OS (MIB_TCP_STATE on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    /// UDP sockets have no state; they are reported as "bound".
    Bound,
    Unknown,
}

impl fmt::Display for TcpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            TcpState::Closed => "CLOSED",
            TcpState::Listen => "LISTEN",
            TcpState::SynSent => "SYN_SENT",
            TcpState::SynReceived => "SYN_RECEIVED",
            TcpState::Established => "ESTABLISHED",
            TcpState::FinWait1 => "FIN_WAIT_1",
            TcpState::FinWait2 => "FIN_WAIT_2",
            TcpState::CloseWait => "CLOSE_WAIT",
            TcpState::Closing => "CLOSING",
            TcpState::LastAck => "LAST_ACK",
            TcpState::TimeWait => "TIME_WAIT",
            TcpState::DeleteTcb => "DELETE_TCB",
            TcpState::Bound => "BOUND",
            TcpState::Unknown => "UNKNOWN",
        };
        f.write_str(s)
    }
}

/// Who initiated the connection, from this computer's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// A remote host connected to a port this computer listens on.
    Inbound,
    /// A local application connected out to a remote host.
    Outbound,
    /// A socket waiting for inbound connections (TCP LISTEN / bound UDP).
    Listening,
    /// Both ends are on this computer (127.0.0.0/8, ::1).
    Loopback,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::Inbound => "inbound",
            Direction::Outbound => "outbound",
            Direction::Listening => "listening",
            Direction::Loopback => "loopback",
        })
    }
}

/// A socket exactly as the OS reports it, before enrichment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawSocket {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: TcpState,
    pub pid: u32,
}

/// Identity of a socket across polls (state is deliberately not part of it).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SocketKey {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub pid: u32,
}

impl RawSocket {
    /// A connected TCP socket is identified by its 4-tuple alone: Windows hands sockets in
    /// TIME_WAIT over to pid 0, and that must not look like a new connection.
    /// Listeners and UDP sockets keep the pid because several processes can share a port.
    pub fn key(&self) -> SocketKey {
        let connected_tcp = self.protocol == Protocol::Tcp && self.remote.is_some();
        SocketKey {
            protocol: self.protocol,
            local: self.local,
            remote: self.remote,
            pid: if connected_tcp { 0 } else { self.pid },
        }
    }
}

/// A socket enriched with process information and direction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: TcpState,
    pub direction: Direction,
    pub pid: u32,
    pub process: String,
    pub exe_path: Option<String>,
    pub first_seen: DateTime<Local>,
    pub last_seen: DateTime<Local>,
}

impl Connection {
    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.remote.map(|r| r.ip())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub cmdline: Option<String>,
    pub parent_pid: Option<u32>,
    pub user: Option<String>,
}

/// A hardware / PnP device present on the computer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Device {
    /// Stable instance id (e.g. `USB\VID_0781&PID_5583\4C530001`).
    pub instance_id: String,
    pub name: String,
    pub class: String,
    pub manufacturer: String,
    /// Bus / enumerator (USB, PCI, BTHENUM, HID, ...).
    pub bus: String,
}

/// A network interface (Ethernet, Wi-Fi, VPN adapter, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub mac: String,
    pub addresses: Vec<String>,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_rate: f64,
    pub tx_rate: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Notice,
    Warning,
    Alert,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "INFO",
            Severity::Notice => "NOTICE",
            Severity::Warning => "WARNING",
            Severity::Alert => "ALERT",
        })
    }
}

/// What happened. Serialised with a `kind` tag so log lines are easy to query.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    MonitorStarted {
        host: String,
        version: String,
        elevated: bool,
    },
    MonitorStopped,
    ConnectionOpened {
        conn: Connection,
    },
    ConnectionClosed {
        conn: Connection,
        duration_secs: i64,
    },
    StateChanged {
        conn: Connection,
        from: TcpState,
        to: TcpState,
    },
    ListenerOpened {
        conn: Connection,
    },
    ListenerClosed {
        conn: Connection,
    },
    ProcessStarted {
        process: ProcessInfo,
    },
    ProcessExited {
        process: ProcessInfo,
    },
    /// First time a given application touched the network during this session.
    AppFirstNetworkActivity {
        process: ProcessInfo,
    },
    DeviceConnected {
        device: Device,
    },
    DeviceRemoved {
        device: Device,
    },
    InterfaceUp {
        interface: String,
        addresses: Vec<String>,
    },
    InterfaceDown {
        interface: String,
    },
    RuleMatched {
        rule: String,
        detail: String,
        conn: Option<Connection>,
    },
    Error {
        message: String,
    },
}

impl EventKind {
    pub fn name(&self) -> &'static str {
        match self {
            EventKind::MonitorStarted { .. } => "monitor_started",
            EventKind::MonitorStopped => "monitor_stopped",
            EventKind::ConnectionOpened { .. } => "connection_opened",
            EventKind::ConnectionClosed { .. } => "connection_closed",
            EventKind::StateChanged { .. } => "state_changed",
            EventKind::ListenerOpened { .. } => "listener_opened",
            EventKind::ListenerClosed { .. } => "listener_closed",
            EventKind::ProcessStarted { .. } => "process_started",
            EventKind::ProcessExited { .. } => "process_exited",
            EventKind::AppFirstNetworkActivity { .. } => "app_first_network_activity",
            EventKind::DeviceConnected { .. } => "device_connected",
            EventKind::DeviceRemoved { .. } => "device_removed",
            EventKind::InterfaceUp { .. } => "interface_up",
            EventKind::InterfaceDown { .. } => "interface_down",
            EventKind::RuleMatched { .. } => "rule_matched",
            EventKind::Error { .. } => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub timestamp: DateTime<Local>,
    pub severity: Severity,
    pub host: String,
    #[serde(flatten)]
    pub kind: EventKind,
}

impl Event {
    /// One-line human readable summary used by the GUI and the text log.
    pub fn summary(&self) -> String {
        fn c(conn: &Connection) -> String {
            let remote = conn
                .remote
                .map(|r| r.to_string())
                .unwrap_or_else(|| "*".into());
            format!(
                "{} {} {} -> {} [{}] {} (pid {})",
                conn.protocol,
                conn.direction,
                conn.local,
                remote,
                conn.state,
                conn.process,
                conn.pid
            )
        }
        match &self.kind {
            EventKind::MonitorStarted {
                host,
                version,
                elevated,
            } => format!("Monitor v{version} started on {host} (administrator: {elevated})"),
            EventKind::MonitorStopped => "Monitor stopped".into(),
            EventKind::ConnectionOpened { conn } => format!("OPEN   {}", c(conn)),
            EventKind::ConnectionClosed {
                conn,
                duration_secs,
            } => {
                format!("CLOSE  {} after {duration_secs}s", c(conn))
            }
            EventKind::StateChanged { conn, from, to } => {
                format!("STATE  {from} -> {to} {}", c(conn))
            }
            EventKind::ListenerOpened { conn } => format!("LISTEN {}", c(conn)),
            EventKind::ListenerClosed { conn } => format!("UNLISTEN {}", c(conn)),
            EventKind::ProcessStarted { process } => format!(
                "Process started: {} (pid {}) {}",
                process.name,
                process.pid,
                process.exe_path.as_deref().unwrap_or("")
            ),
            EventKind::ProcessExited { process } => {
                format!("Process exited: {} (pid {})", process.name, process.pid)
            }
            EventKind::AppFirstNetworkActivity { process } => format!(
                "Application uses network for the first time this session: {} (pid {}) {}",
                process.name,
                process.pid,
                process.exe_path.as_deref().unwrap_or("")
            ),
            EventKind::DeviceConnected { device } => format!(
                "Device connected: {} [{}] bus={} id={}",
                device.name, device.class, device.bus, device.instance_id
            ),
            EventKind::DeviceRemoved { device } => format!(
                "Device removed: {} [{}] bus={} id={}",
                device.name, device.class, device.bus, device.instance_id
            ),
            EventKind::InterfaceUp {
                interface,
                addresses,
            } => {
                format!("Network interface up: {interface} {}", addresses.join(", "))
            }
            EventKind::InterfaceDown { interface } => {
                format!("Network interface down: {interface}")
            }
            EventKind::RuleMatched { rule, detail, .. } => format!("RULE [{rule}] {detail}"),
            EventKind::Error { message } => format!("Error: {message}"),
        }
    }
}

pub fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
        }
    }
}

pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link local
                || v6.to_ipv4_mapped().map(|v4| v4.is_private()).unwrap_or(false)
        }
    }
}
