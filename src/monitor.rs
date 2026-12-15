//! The monitoring engine: polls the OS, diffs against the previous poll, turns differences into
//! events, evaluates rules, writes logs and publishes the current state for the GUI.

use crate::config::Config;
use crate::logger::EventLogger;
use crate::model::*;
use crate::platform;
use crate::rules::{Hit, RuleEngine};
use chrono::Local;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

const MAX_RECENT_EVENTS: usize = 20_000;

/// Callback invoked on the engine thread with the events of each poll.
pub type EventSink = Box<dyn Fn(&[Event]) + Send>;

/// State published to the GUI after each poll.
#[derive(Default)]
pub struct SharedState {
    pub connections: Vec<Connection>,
    pub processes: HashMap<u32, ProcessInfo>,
    pub devices: Vec<Device>,
    pub interfaces: Vec<Interface>,
    pub recent_events: VecDeque<Event>,
    pub host: String,
    pub elevated: bool,
    pub log_dir: PathBuf,
    pub polls: u64,
    pub events_total: u64,
    pub alerts_total: u64,
    pub last_poll_ms: u128,
    pub last_error: Option<String>,
    pub last_snapshot: Option<PathBuf>,
}

pub enum Command {
    Snapshot,
}

pub struct Monitor {
    pub shared: Arc<RwLock<SharedState>>,
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    cmd: Sender<Command>,
    handle: Option<JoinHandle<()>>,
}

impl Monitor {
    /// Starts the engine on a background thread. `on_events` is called after every poll that
    /// produced events (used by the headless mode to print them, and by the GUI to repaint).
    pub fn start(cfg: Config, on_events: EventSink) -> anyhow::Result<Self> {
        let shared = Arc::new(RwLock::new(SharedState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let engine = Engine::new(cfg)?;
        {
            let mut s = shared.write();
            s.host = engine.host.clone();
            s.elevated = engine.elevated;
            s.log_dir = engine.cfg.log_dir.clone();
        }
        let (sh, st, pa) = (shared.clone(), stop.clone(), paused.clone());
        let handle = std::thread::Builder::new()
            .name("tcpmonitor-engine".into())
            .spawn(move || engine.run(sh, st, pa, rx, on_events))?;
        Ok(Self {
            shared,
            stop,
            paused,
            cmd: tx,
            handle: Some(handle),
        })
    }

    pub fn request_snapshot(&self) {
        let _ = self.cmd.send(Command::Snapshot);
    }

    pub fn set_paused(&self, p: bool) {
        self.paused.store(p, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Engine {
    pub cfg: Config,
    rules: RuleEngine,
    logger: Option<EventLogger>,
    sys: System,
    users: Option<Users>,
    networks: Option<Networks>,
    pub host: String,
    pub elevated: bool,
    conns: HashMap<SocketKey, Connection>,
    procs: HashMap<u32, ProcessInfo>,
    seen_apps: HashSet<String>,
    devices: HashMap<String, Device>,
    ifaces: HashMap<String, Interface>,
    last_device_poll: Option<Instant>,
    last_net_poll: Instant,
    busy_alerted: HashSet<u32>,
    first_poll: bool,
    startup_warnings: Vec<String>,
}

impl Engine {
    pub fn new(cfg: Config) -> anyhow::Result<Self> {
        let (rules, startup_warnings) = RuleEngine::new(&cfg.rules);
        let logger = Some(EventLogger::new(&cfg)?);
        Ok(Self {
            rules,
            logger,
            sys: System::new().map_err(|e| anyhow::anyhow!("sysinfo: {e:?}"))?,
            users: Users::new_with_refreshed_list().ok(),
            networks: Networks::new_with_refreshed_list().ok(),
            host: System::host_name().unwrap_or_else(|_| "unknown-host".into()),
            elevated: platform::is_elevated(),
            conns: HashMap::new(),
            procs: HashMap::new(),
            seen_apps: HashSet::new(),
            devices: HashMap::new(),
            ifaces: HashMap::new(),
            last_device_poll: None,
            last_net_poll: Instant::now(),
            busy_alerted: HashSet::new(),
            first_poll: true,
            startup_warnings,
            cfg,
        })
    }

    /// Engine without log files (used by `snapshot` and tests).
    pub fn new_without_logging(mut cfg: Config) -> anyhow::Result<Self> {
        cfg.log_dir = std::env::temp_dir();
        let mut e = Self::new(cfg)?;
        e.logger = None;
        Ok(e)
    }

    fn event(&self, severity: Severity, kind: EventKind) -> Event {
        Event {
            timestamp: Local::now(),
            severity,
            host: self.host.clone(),
            kind,
        }
    }

    fn run(
        mut self,
        shared: Arc<RwLock<SharedState>>,
        stop: Arc<AtomicBool>,
        paused: Arc<AtomicBool>,
        rx: Receiver<Command>,
        on_events: EventSink,
    ) {
        let mut start = vec![self.event(
            Severity::Notice,
            EventKind::MonitorStarted {
                host: self.host.clone(),
                version: env!("CARGO_PKG_VERSION").into(),
                elevated: self.elevated,
            },
        )];
        if !self.elevated {
            start.push(self.event(
                Severity::Warning,
                EventKind::Error {
                    message: "not running as administrator: owners of some system sockets and paths of protected processes will be missing".into(),
                },
            ));
        }
        for w in std::mem::take(&mut self.startup_warnings) {
            start.push(self.event(Severity::Warning, EventKind::Error { message: w }));
        }
        self.publish(&shared, start, &on_events);

        let interval = Duration::from_millis(self.cfg.poll_interval_ms.max(100));
        while !stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let mut snapshot_requested = false;
            while let Ok(cmd) = rx.try_recv() {
                match cmd {
                    Command::Snapshot => snapshot_requested = true,
                }
            }
            if !paused.load(Ordering::Relaxed) {
                let events = self.poll();
                if self.first_poll_done_snapshot_pending() || snapshot_requested {
                    self.write_snapshot(&shared);
                }
                {
                    let mut s = shared.write();
                    s.last_poll_ms = t0.elapsed().as_millis();
                    s.polls += 1;
                }
                self.publish(&shared, events, &on_events);
            } else if snapshot_requested {
                self.write_snapshot(&shared);
            }
            // Sleep in small steps so stopping is responsive.
            while t0.elapsed() < interval && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let ev = vec![self.event(Severity::Notice, EventKind::MonitorStopped)];
        self.publish(&shared, ev, &on_events);
    }

    fn first_poll_done_snapshot_pending(&mut self) -> bool {
        // `first_poll` is cleared by poll(); remember once whether a startup snapshot is due.
        if self.cfg.startup_snapshot {
            self.cfg.startup_snapshot = false;
            return true;
        }
        false
    }

    fn write_snapshot(&self, shared: &Arc<RwLock<SharedState>>) {
        let Some(logger) = &self.logger else { return };
        let res = logger.write_snapshot(&self.snapshot_json());
        let mut s = shared.write();
        match res {
            Ok(p) => s.last_snapshot = Some(p),
            Err(e) => s.last_error = Some(format!("snapshot failed: {e}")),
        }
    }

    pub fn snapshot_json(&self) -> serde_json::Value {
        let mut conns: Vec<&Connection> = self.conns.values().collect();
        conns.sort_by(|a, b| (a.process.as_str(), a.local).cmp(&(b.process.as_str(), b.local)));
        let mut procs: Vec<&ProcessInfo> = self.procs.values().collect();
        procs.sort_by_key(|p| p.pid);
        let mut devs: Vec<&Device> = self.devices.values().collect();
        devs.sort_by(|a, b| (&a.class, &a.name).cmp(&(&b.class, &b.name)));
        serde_json::json!({
            "host": self.host,
            "timestamp": Local::now().to_rfc3339(),
            "elevated": self.elevated,
            "connections": conns,
            "processes": procs,
            "devices": devs,
            "interfaces": self.ifaces.values().collect::<Vec<_>>(),
        })
    }

    pub fn connections(&self) -> Vec<Connection> {
        self.conns.values().cloned().collect()
    }

    fn publish(
        &mut self,
        shared: &Arc<RwLock<SharedState>>,
        events: Vec<Event>,
        on_events: &dyn Fn(&[Event]),
    ) {
        let mut log_err = None;
        if let Some(l) = self.logger.as_mut()
            && let Err(e) = l.write(&events)
        {
            log_err = Some(format!(
                "cannot write log files in {}: {e}",
                l.dir().display()
            ));
        }
        let mut conns: Vec<Connection> = self.conns.values().cloned().collect();
        conns.sort_by_key(|c| std::cmp::Reverse(c.first_seen));
        {
            let mut s = shared.write();
            s.connections = conns;
            s.processes = self.procs.clone();
            s.devices = self.devices.values().cloned().collect();
            s.devices
                .sort_by(|a, b| (&a.class, &a.name).cmp(&(&b.class, &b.name)));
            s.interfaces = self.ifaces.values().cloned().collect();
            s.interfaces.sort_by(|a, b| a.name.cmp(&b.name));
            s.events_total += events.len() as u64;
            s.alerts_total += events
                .iter()
                .filter(|e| e.severity >= Severity::Warning)
                .count() as u64;
            for e in &events {
                s.recent_events.push_back(e.clone());
            }
            while s.recent_events.len() > MAX_RECENT_EVENTS {
                s.recent_events.pop_front();
            }
            if log_err.is_some() {
                s.last_error = log_err;
            }
        }
        if !events.is_empty() {
            on_events(&events);
        }
    }

    // ------------------------------------------------------------------ polling

    /// One monitoring cycle. Returns the events it produced.
    pub fn poll(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        self.poll_processes(&mut events);
        self.poll_interfaces(&mut events);
        self.poll_sockets(&mut events);
        if self.cfg.monitor_devices {
            let due = self
                .last_device_poll
                .map(|t| t.elapsed() >= Duration::from_millis(self.cfg.device_poll_interval_ms))
                .unwrap_or(true);
            if due {
                self.last_device_poll = Some(Instant::now());
                self.poll_devices(&mut events);
            }
        }
        self.first_poll = false;
        events
    }

    fn poll_processes(&mut self, events: &mut Vec<Event>) {
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet),
        );
        let mut now = HashMap::with_capacity(self.sys.processes().len());
        for (pid, p) in self.sys.processes() {
            let pid = pid.as_u32();
            // Reuse cached info: fields such as the command line do not change.
            if let Some(old) = self.procs.get(&pid)
                && old.name == p.name().to_string_lossy()
            {
                now.insert(pid, old.clone());
                continue;
            }
            let cmd: Vec<String> = p
                .cmd()
                .iter()
                .map(|c| c.to_string_lossy().into_owned())
                .collect();
            let user = p.user_id().and_then(|uid| {
                self.users
                    .as_ref()
                    .and_then(|u| u.get_user_by_id(uid))
                    .map(|u| u.name().to_string())
            });
            now.insert(
                pid,
                ProcessInfo {
                    pid,
                    name: p.name().to_string_lossy().into_owned(),
                    exe_path: p.exe().map(|e| e.display().to_string()),
                    cmdline: if cmd.is_empty() {
                        None
                    } else {
                        Some(cmd.join(" "))
                    },
                    parent_pid: p.parent().map(|pp| pp.as_u32()),
                    user,
                },
            );
        }
        if !self.first_poll && self.cfg.log_process_events {
            for (pid, p) in &now {
                if !self.procs.contains_key(pid) {
                    events.push(self.event(
                        Severity::Info,
                        EventKind::ProcessStarted { process: p.clone() },
                    ));
                }
            }
            for (pid, p) in &self.procs {
                if !now.contains_key(pid) {
                    events.push(self.event(
                        Severity::Info,
                        EventKind::ProcessExited { process: p.clone() },
                    ));
                }
            }
        }
        // Keep exited processes around for one more cycle so sockets that outlive them by a
        // poll still resolve to a name.
        self.procs = now;
    }

    fn process_name(&self, pid: u32) -> (String, Option<String>) {
        match pid {
            0 => ("System Idle Process".into(), None),
            4 if !self.procs.contains_key(&4) => ("System".into(), None),
            _ => match self.procs.get(&pid) {
                Some(p) => (p.name.clone(), p.exe_path.clone()),
                None => (format!("<pid {pid}>"), None),
            },
        }
    }

    fn poll_sockets(&mut self, events: &mut Vec<Event>) {
        let raw = match platform::sockets() {
            Ok(r) => r,
            Err(e) => {
                events.push(self.event(
                    Severity::Warning,
                    EventKind::Error {
                        message: format!("reading socket tables failed: {e}"),
                    },
                ));
                return;
            }
        };
        let now = Local::now();
        // Local endpoints that accept connections: used to tell inbound from outbound.
        let listeners: Vec<SocketAddr> = raw
            .iter()
            .filter(|s| s.protocol == Protocol::Tcp && s.state == TcpState::Listen)
            .map(|s| s.local)
            .collect();
        let is_listening_port = |local: &SocketAddr| {
            listeners.iter().any(|l| {
                l.port() == local.port()
                    && (l.ip().is_unspecified() || l.ip() == local.ip() || mapped_eq(l, local))
            })
        };

        // Addresses that belong to this computer: both ends of a connection to one of them are local.
        let mut own_ips: HashSet<std::net::IpAddr> = raw
            .iter()
            .map(|s| s.local.ip())
            .filter(|ip| !ip.is_unspecified())
            .collect();
        for i in self.ifaces.values() {
            own_ips.extend(
                i.addresses
                    .iter()
                    .filter_map(|a| a.split('/').next()?.parse::<std::net::IpAddr>().ok()),
            );
        }

        let mut current: HashMap<SocketKey, Connection> = HashMap::with_capacity(raw.len());
        for s in &raw {
            let key = s.key();
            if current.contains_key(&key) {
                continue;
            }
            if let Some(prev) = self.conns.get(&key) {
                let mut c = prev.clone();
                c.state = s.state;
                c.last_seen = now;
                // TIME_WAIT sockets are owned by pid 0; keep the original owner.
                if s.pid != 0 && s.pid != c.pid {
                    c.pid = s.pid;
                    (c.process, c.exe_path) = self.process_name(s.pid);
                }
                current.insert(key, c);
                continue;
            }
            let loopback = is_loopback(&s.local.ip())
                || s.remote
                    .map(|r| is_loopback(&r.ip()) || own_ips.contains(&r.ip()))
                    .unwrap_or(false);
            let direction = if s.remote.is_none() {
                Direction::Listening
            } else if loopback {
                Direction::Loopback
            } else if s.state == TcpState::SynReceived || is_listening_port(&s.local) {
                Direction::Inbound
            } else {
                Direction::Outbound
            };
            let (process, exe_path) = self.process_name(s.pid);
            current.insert(
                key,
                Connection {
                    protocol: s.protocol,
                    local: s.local,
                    remote: s.remote,
                    state: s.state,
                    direction,
                    pid: s.pid,
                    process,
                    exe_path,
                    first_seen: now,
                    last_seen: now,
                },
            );
        }

        // --- new sockets
        let mut new_keys: Vec<&SocketKey> = current
            .keys()
            .filter(|k| !self.conns.contains_key(*k))
            .collect();
        new_keys.sort();
        for key in new_keys {
            let c = &current[key];
            let loud = self.should_log(c);
            if !self.first_poll && loud {
                let kind = if c.direction == Direction::Listening {
                    EventKind::ListenerOpened { conn: c.clone() }
                } else {
                    EventKind::ConnectionOpened { conn: c.clone() }
                };
                let sev = if c.state == TcpState::Listen {
                    Severity::Notice
                } else {
                    Severity::Info
                };
                events.push(self.event(sev, kind));
            }
            if c.direction != Direction::Loopback && c.pid != 0 {
                let app_key = c
                    .exe_path
                    .clone()
                    .unwrap_or_else(|| c.process.clone())
                    .to_lowercase();
                if self.seen_apps.insert(app_key) {
                    if let Some(p) = self.procs.get(&c.pid).cloned() {
                        events.push(self.event(
                            Severity::Notice,
                            EventKind::AppFirstNetworkActivity { process: p },
                        ));
                    }
                    if let Some(hit) = self.rules.check_app(c) {
                        events.push(self.rule_event(hit, Some(c.clone())));
                    }
                }
            }
            if c.protocol == Protocol::Tcp || self.cfg.log_udp {
                for hit in self.rules.check_new(c) {
                    events.push(self.rule_event(hit, Some(c.clone())));
                }
            }
        }

        // --- state changes
        if self.cfg.log_state_changes && !self.first_poll {
            for (key, c) in &current {
                if let Some(prev) = self.conns.get(key)
                    && prev.state != c.state
                    && self.should_log(c)
                {
                    events.push(self.event(
                        Severity::Info,
                        EventKind::StateChanged {
                            conn: c.clone(),
                            from: prev.state,
                            to: c.state,
                        },
                    ));
                }
            }
        }

        // --- closed sockets
        for (key, c) in &self.conns {
            if !current.contains_key(key) && self.should_log(c) {
                let kind = if c.direction == Direction::Listening {
                    EventKind::ListenerClosed { conn: c.clone() }
                } else {
                    EventKind::ConnectionClosed {
                        conn: c.clone(),
                        duration_secs: (now - c.first_seen).num_seconds(),
                    }
                };
                events.push(self.event(Severity::Info, kind));
            }
        }

        // --- per-process connection count
        let max = self.rules.max_conns();
        if max > 0 {
            let mut counts: HashMap<u32, usize> = HashMap::new();
            for c in current.values() {
                if c.pid != 0
                    && c.direction != Direction::Listening
                    && c.direction != Direction::Loopback
                {
                    *counts.entry(c.pid).or_default() += 1;
                }
            }
            for (pid, n) in &counts {
                if *n > max && self.busy_alerted.insert(*pid) {
                    let (name, _) = self.process_name(*pid);
                    events.push(self.rule_event(
                        Hit {
                            rule: "too_many_connections",
                            severity: Severity::Warning,
                            detail: format!("{name} (pid {pid}) holds {n} connections (limit {max}) - possible scan, flood or botnet activity"),
                        },
                        None,
                    ));
                }
            }
            self.busy_alerted
                .retain(|pid| counts.get(pid).copied().unwrap_or(0) > max / 2);
        }

        self.conns = current;
    }

    fn should_log(&self, c: &Connection) -> bool {
        (self.cfg.log_loopback || c.direction != Direction::Loopback)
            && (self.cfg.log_udp || c.protocol == Protocol::Tcp)
    }

    fn rule_event(&self, hit: Hit, conn: Option<Connection>) -> Event {
        self.event(
            hit.severity,
            EventKind::RuleMatched {
                rule: hit.rule.into(),
                detail: hit.detail,
                conn,
            },
        )
    }

    fn poll_interfaces(&mut self, events: &mut Vec<Event>) {
        let Some(nets) = self.networks.as_mut() else {
            return;
        };
        nets.refresh(true);
        let elapsed = self.last_net_poll.elapsed().as_secs_f64().max(0.001);
        self.last_net_poll = Instant::now();
        let mut now = HashMap::new();
        for (name, data) in nets.iter() {
            let name = name.to_string_lossy().into_owned();
            let prev = self.ifaces.get(&name);
            let rx = data.total_received();
            let tx = data.total_transmitted();
            let rate = |cur: u64, old: Option<u64>| {
                old.map(|o| cur.saturating_sub(o) as f64 / elapsed)
                    .unwrap_or(0.0)
            };
            now.insert(
                name.clone(),
                Interface {
                    name: name.clone(),
                    mac: data.mac_address().to_string(),
                    addresses: data.ip_networks().iter().map(|n| n.to_string()).collect(),
                    rx_bytes_total: rx,
                    tx_bytes_total: tx,
                    rx_rate: rate(rx, prev.map(|p| p.rx_bytes_total)),
                    tx_rate: rate(tx, prev.map(|p| p.tx_bytes_total)),
                },
            );
        }
        if !self.first_poll {
            for (name, i) in &now {
                if !self.ifaces.contains_key(name) {
                    events.push(self.event(
                        Severity::Notice,
                        EventKind::InterfaceUp {
                            interface: name.clone(),
                            addresses: i.addresses.clone(),
                        },
                    ));
                }
            }
            for name in self.ifaces.keys() {
                if !now.contains_key(name) {
                    events.push(self.event(
                        Severity::Notice,
                        EventKind::InterfaceDown {
                            interface: name.clone(),
                        },
                    ));
                }
            }
        }
        self.ifaces = now;
    }

    fn poll_devices(&mut self, events: &mut Vec<Event>) {
        let list = match platform::devices() {
            Ok(l) => l,
            Err(e) => {
                events.push(self.event(
                    Severity::Warning,
                    EventKind::Error {
                        message: format!("device enumeration failed: {e}"),
                    },
                ));
                return;
            }
        };
        let now: HashMap<String, Device> = list
            .into_iter()
            .map(|d| (d.instance_id.clone(), d))
            .collect();
        // The first device scan is a baseline; it is recorded in the startup snapshot.
        if self.last_device_poll.is_some() && !self.devices.is_empty() {
            for (id, d) in &now {
                if !self.devices.contains_key(id) {
                    events.push(self.event(
                        device_severity(d),
                        EventKind::DeviceConnected { device: d.clone() },
                    ));
                }
            }
            for (id, d) in &self.devices {
                if !now.contains_key(id) {
                    events.push(self.event(
                        Severity::Notice,
                        EventKind::DeviceRemoved { device: d.clone() },
                    ));
                }
            }
        }
        self.devices = now;
    }
}

/// Removable storage, phones and new network adapters are what matters most for data
/// exfiltration and rogue-network analysis.
fn device_severity(d: &Device) -> Severity {
    let class = d.class.to_lowercase();
    let bus = d.bus.to_uppercase();
    if ["diskdrive", "wpd", "net", "cdrom", "volume"].contains(&class.as_str()) || bus == "USBSTOR"
    {
        Severity::Warning
    } else {
        Severity::Notice
    }
}

fn mapped_eq(a: &SocketAddr, b: &SocketAddr) -> bool {
    use std::net::IpAddr;
    let norm = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    norm(a.ip()) == norm(b.ip())
}
