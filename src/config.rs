//! TOML configuration. Every field has a default so a partial file is fine.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// How often the socket tables are polled, in milliseconds.
    pub poll_interval_ms: u64,
    /// How often devices are enumerated, in milliseconds.
    pub device_poll_interval_ms: u64,
    /// Folder that receives the daily log files.
    pub log_dir: PathBuf,
    /// Write machine-readable JSON Lines (`.jsonl`) – one event per line, ideal for SIEM import.
    pub log_jsonl: bool,
    /// Also write a human readable text log (`.log`).
    pub log_text: bool,
    /// Also write a CSV of connection events (`connections-*.csv`) for spreadsheets.
    pub log_csv: bool,
    /// Delete log files older than this many days (0 = keep forever).
    pub retention_days: u32,
    /// Log connections where both ends are on this computer.
    pub log_loopback: bool,
    /// Log UDP socket binds (can be noisy because of DNS clients).
    pub log_udp: bool,
    /// Log TCP state transitions (SYN_SENT -> ESTABLISHED, ...).
    pub log_state_changes: bool,
    /// Log every process start / exit (not only processes that use the network).
    pub log_process_events: bool,
    /// Detect USB / Bluetooth / PnP devices being connected or removed.
    pub monitor_devices: bool,
    /// Write a full snapshot (processes, sockets, devices, interfaces) when monitoring starts.
    pub startup_snapshot: bool,
    pub rules: Rules,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    /// Remote or local ports frequently used by malware, backdoors and remote-control tools.
    pub suspicious_ports: Vec<u16>,
    /// Alert when a program starts listening on a new TCP port.
    pub alert_new_listener: bool,
    /// Alert when a host on the public internet connects in to this computer.
    pub alert_inbound_public: bool,
    /// IPs or CIDR ranges (e.g. `203.0.113.0/24`) that should never be contacted.
    pub blocklist: Vec<String>,
    /// Optional file with one IP / CIDR per line (`#` comments allowed).
    pub blocklist_file: Option<PathBuf>,
    /// Programs that should be flagged when they talk to the network (case-insensitive).
    pub watched_processes: Vec<String>,
    /// Programs that never trigger rules (case-insensitive name or full path).
    pub trusted_processes: Vec<String>,
    /// Alert when a single process holds more than this many connections (0 = off).
    pub max_connections_per_process: usize,
    /// Alert when a process runs from a user-writable folder (Temp, Downloads, AppData) and uses the network.
    pub alert_user_writable_path: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            suspicious_ports: vec![
                23, 1337, 2323, 3389, 4444, 5555, 5900, 6666, 6667, 6697, 8291, 9001, 9050, 12345,
                20000, 31337,
            ],
            alert_new_listener: true,
            alert_inbound_public: true,
            blocklist: vec![],
            blocklist_file: None,
            watched_processes: [
                "powershell.exe",
                "pwsh.exe",
                "cmd.exe",
                "wscript.exe",
                "cscript.exe",
                "mshta.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "certutil.exe",
                "bitsadmin.exe",
                "msbuild.exe",
                "installutil.exe",
            ]
            .map(String::from)
            .to_vec(),
            trusted_processes: vec![],
            max_connections_per_process: 300,
            alert_user_writable_path: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            poll_interval_ms: 1000,
            device_poll_interval_ms: 3000,
            log_dir: default_log_dir(),
            log_jsonl: true,
            log_text: true,
            log_csv: true,
            retention_days: 90,
            log_loopback: false,
            log_udp: true,
            log_state_changes: false,
            log_process_events: true,
            monitor_devices: true,
            startup_snapshot: true,
            rules: Rules::default(),
        }
    }
}

pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("TcpMonitor")
    } else {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".tcpmonitor"))
            .unwrap_or_else(|| PathBuf::from(".tcpmonitor"))
    }
}

fn default_log_dir() -> PathBuf {
    default_data_dir().join("logs")
}

pub fn default_config_path() -> PathBuf {
    default_data_dir().join("config.toml")
}

impl Config {
    /// Loads the file if it exists, otherwise returns defaults.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}
