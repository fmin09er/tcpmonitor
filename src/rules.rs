//! Simple detection rules evaluated on every new connection / listener.

use crate::config::Rules;
use crate::model::{Connection, Direction, Severity, TcpState, is_private};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse().ok().filter(|&p| p <= max)?,
            None => max,
        };
        Some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
            v4 => *v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(n) & mask) == (u32::from(i) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        }
    }
}

pub struct Hit {
    pub rule: &'static str,
    pub severity: Severity,
    pub detail: String,
}

pub struct RuleEngine {
    cfg: Rules,
    blocklist: Vec<Cidr>,
    watched: Vec<String>,
    trusted: Vec<String>,
}

impl RuleEngine {
    pub fn new(cfg: &Rules) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let mut blocklist = Vec::new();
        let mut add = |s: &str, src: &str| {
            let s = s.split('#').next().unwrap_or("").trim();
            if s.is_empty() {
                return;
            }
            match Cidr::parse(s) {
                Some(c) => blocklist.push(c),
                None => warnings.push(format!("ignoring invalid blocklist entry '{s}' in {src}")),
            }
        };
        for e in &cfg.blocklist {
            add(e, "config");
        }
        if let Some(path) = &cfg.blocklist_file {
            match std::fs::read_to_string(path) {
                Ok(text) => text
                    .lines()
                    .for_each(|l| add(l, &path.display().to_string())),
                Err(e) => warnings.push(format!(
                    "cannot read blocklist file {}: {e}",
                    path.display()
                )),
            }
        }
        let lower = |v: &Vec<String>| v.iter().map(|s| s.to_lowercase()).collect();
        (
            Self {
                cfg: cfg.clone(),
                blocklist,
                watched: lower(&cfg.watched_processes),
                trusted: lower(&cfg.trusted_processes),
            },
            warnings,
        )
    }

    fn is_trusted(&self, c: &Connection) -> bool {
        let name = c.process.to_lowercase();
        let path = c.exe_path.as_deref().unwrap_or("").to_lowercase();
        self.trusted
            .iter()
            .any(|t| *t == name || (!path.is_empty() && *t == path))
    }

    /// Rules for a socket that just appeared.
    pub fn check_new(&self, c: &Connection) -> Vec<Hit> {
        let mut hits = Vec::new();
        if self.is_trusted(c) || c.direction == Direction::Loopback {
            return hits;
        }
        let name = c.process.to_lowercase();

        if let Some(remote) = c.remote_ip()
            && let Some(b) = self.blocklist.iter().find(|b| b.contains(&remote))
        {
            hits.push(Hit {
                rule: "blocklisted_ip",
                severity: Severity::Alert,
                detail: format!(
                    "{} (pid {}) {} {} which is on the blocklist ({}/{})",
                    c.process,
                    c.pid,
                    if c.direction == Direction::Inbound {
                        "accepted a connection from"
                    } else {
                        "connected to"
                    },
                    remote,
                    b.addr,
                    b.prefix
                ),
            });
        }

        let ports: Vec<u16> = match c.direction {
            Direction::Outbound => c.remote.map(|r| vec![r.port()]).unwrap_or_default(),
            Direction::Inbound | Direction::Listening => vec![c.local.port()],
            Direction::Loopback => vec![],
        };
        for p in ports {
            if self.cfg.suspicious_ports.contains(&p)
                && !(c.protocol == crate::model::Protocol::Udp
                    && c.direction == Direction::Listening)
            {
                hits.push(Hit {
                    rule: "suspicious_port",
                    severity: Severity::Warning,
                    detail: format!(
                        "{} (pid {}) uses suspicious port {p} ({})",
                        c.process, c.pid, c.direction
                    ),
                });
            }
        }

        if self.cfg.alert_new_listener && c.state == TcpState::Listen && !c.local.ip().is_loopback()
        {
            hits.push(Hit {
                rule: "new_listener",
                severity: Severity::Notice,
                detail: format!(
                    "{} (pid {}) started listening on {} - reachable from the network",
                    c.process, c.pid, c.local
                ),
            });
        }

        if self.cfg.alert_inbound_public
            && c.direction == Direction::Inbound
            && let Some(r) = c.remote_ip()
            && !is_private(&r)
        {
            hits.push(Hit {
                rule: "inbound_from_internet",
                severity: Severity::Warning,
                detail: format!(
                    "public host {r} connected in to {} owned by {} (pid {})",
                    c.local, c.process, c.pid
                ),
            });
        }

        if c.direction != Direction::Listening && self.watched.contains(&name) {
            hits.push(Hit {
                rule: "watched_process_network",
                severity: Severity::Warning,
                detail: format!(
                    "{} (pid {}) opened a network connection to {}",
                    c.process,
                    c.pid,
                    c.remote.map(|r| r.to_string()).unwrap_or_default()
                ),
            });
        }
        hits
    }

    /// Rule evaluated once per application when it first uses the network.
    pub fn check_app(&self, c: &Connection) -> Option<Hit> {
        if !self.cfg.alert_user_writable_path || self.is_trusted(c) {
            return None;
        }
        let path = c.exe_path.as_deref()?.to_lowercase().replace('/', "\\");
        let risky = [
            "\\appdata\\local\\temp\\",
            "\\windows\\temp\\",
            "\\downloads\\",
            "\\appdata\\roaming\\",
            "\\users\\public\\",
            "\\$recycle.bin\\",
        ];
        risky.iter().find(|r| path.contains(*r)).map(|r| Hit {
            rule: "network_from_user_writable_path",
            severity: Severity::Warning,
            detail: format!(
                "{} (pid {}) runs from a user-writable folder ({}) and uses the network: {}",
                c.process,
                c.pid,
                r.trim_matches('\\'),
                c.exe_path.as_deref().unwrap_or_default()
            ),
        })
    }

    pub fn max_conns(&self) -> usize {
        self.cfg.max_connections_per_process
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains(&"10.1.200.3".parse().unwrap()));
        assert!(!c.contains(&"10.2.0.1".parse().unwrap()));
        assert!(c.contains(&"::ffff:10.1.0.9".parse().unwrap()));
        let single = Cidr::parse("203.0.113.7").unwrap();
        assert!(single.contains(&"203.0.113.7".parse().unwrap()));
        assert!(!single.contains(&"203.0.113.8".parse().unwrap()));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(&"2001:db8:1::1".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains(&"8.8.8.8".parse().unwrap())
        );
    }

    fn conn(
        process: &str,
        dir: Direction,
        local: &str,
        remote: Option<&str>,
        state: TcpState,
    ) -> Connection {
        let now = chrono::Local::now();
        Connection {
            protocol: crate::model::Protocol::Tcp,
            local: local.parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            state,
            direction: dir,
            pid: 1234,
            process: process.into(),
            exe_path: Some(format!("C:\\Users\\bob\\Downloads\\{process}")),
            first_seen: now,
            last_seen: now,
        }
    }

    fn rules_hit(hits: &[Hit]) -> Vec<&'static str> {
        hits.iter().map(|h| h.rule).collect()
    }

    #[test]
    fn detects_blocklist_suspicious_port_and_watched_process() {
        let cfg = Rules {
            blocklist: vec!["198.51.100.0/24".into()],
            ..Rules::default()
        };
        let (engine, warnings) = RuleEngine::new(&cfg);
        assert!(warnings.is_empty());
        let c = conn(
            "powershell.exe",
            Direction::Outbound,
            "10.0.0.5:50000",
            Some("198.51.100.7:4444"),
            TcpState::Established,
        );
        let hits = rules_hit(&engine.check_new(&c));
        assert!(hits.contains(&"blocklisted_ip"));
        assert!(hits.contains(&"suspicious_port"));
        assert!(hits.contains(&"watched_process_network"));
        assert_eq!(
            engine.check_app(&c).map(|h| h.rule),
            Some("network_from_user_writable_path")
        );
    }

    #[test]
    fn inbound_from_public_ip_and_trusted_processes() {
        let (engine, _) = RuleEngine::new(&Rules::default());
        let pub_in = conn(
            "server.exe",
            Direction::Inbound,
            "10.0.0.5:8080",
            Some("8.8.8.8:51000"),
            TcpState::Established,
        );
        assert!(rules_hit(&engine.check_new(&pub_in)).contains(&"inbound_from_internet"));
        let lan_in = conn(
            "server.exe",
            Direction::Inbound,
            "10.0.0.5:8080",
            Some("10.0.0.9:51000"),
            TcpState::Established,
        );
        assert!(engine.check_new(&lan_in).is_empty());

        let cfg = Rules {
            trusted_processes: vec!["SERVER.EXE".into()],
            ..Rules::default()
        };
        let (trusting, _) = RuleEngine::new(&cfg);
        assert!(trusting.check_new(&pub_in).is_empty());
    }
}
