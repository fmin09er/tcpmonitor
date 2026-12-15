//! Daily rotating log files for later security analysis.
//!
//! * `events-YYYY-MM-DD.jsonl` – every event as one JSON object per line (SIEM / jq / Splunk / ELK).
//! * `events-YYYY-MM-DD.log`   – the same events as readable text.
//! * `alerts-YYYY-MM-DD.jsonl` – only rule hits and warnings, for quick triage.
//! * `connections-YYYY-MM-DD.csv` – connection open/close events for spreadsheets.
//! * `snapshot-YYYYMMDD-HHMMSS.json` – full state when monitoring starts or on request.

use crate::config::Config;
use crate::model::{Event, EventKind, Severity};
use anyhow::Result;
use chrono::{Local, NaiveDate};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

struct DayFiles {
    date: NaiveDate,
    jsonl: Option<BufWriter<File>>,
    text: Option<BufWriter<File>>,
    alerts: BufWriter<File>,
    csv: Option<BufWriter<File>>,
}

pub struct EventLogger {
    dir: PathBuf,
    jsonl: bool,
    text: bool,
    csv: bool,
    retention_days: u32,
    files: Option<DayFiles>,
}

fn open_append(path: &Path) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(
        OpenOptions::new().create(true).append(true).open(path)?,
    ))
}

impl EventLogger {
    pub fn new(cfg: &Config) -> Result<Self> {
        fs::create_dir_all(&cfg.log_dir)?;
        let mut l = Self {
            dir: cfg.log_dir.clone(),
            jsonl: cfg.log_jsonl,
            text: cfg.log_text,
            csv: cfg.log_csv,
            retention_days: cfg.retention_days,
            files: None,
        };
        l.rotate_if_needed()?;
        Ok(l)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn rotate_if_needed(&mut self) -> Result<()> {
        let today = Local::now().date_naive();
        if self.files.as_ref().map(|f| f.date) == Some(today) {
            return Ok(());
        }
        if let Some(mut old) = self.files.take() {
            flush_all(&mut old);
        }
        let d = today.format("%Y-%m-%d");
        let csv = if self.csv {
            let path = self.dir.join(format!("connections-{d}.csv"));
            let new = !path.exists();
            let mut w = open_append(&path)?;
            if new {
                writeln!(
                    w,
                    "timestamp,event,protocol,direction,local,remote,state,pid,process,exe_path,duration_secs"
                )?;
            }
            Some(w)
        } else {
            None
        };
        self.files = Some(DayFiles {
            date: today,
            jsonl: if self.jsonl {
                Some(open_append(&self.dir.join(format!("events-{d}.jsonl")))?)
            } else {
                None
            },
            text: if self.text {
                Some(open_append(&self.dir.join(format!("events-{d}.log")))?)
            } else {
                None
            },
            alerts: open_append(&self.dir.join(format!("alerts-{d}.jsonl")))?,
            csv,
        });
        self.cleanup_old();
        Ok(())
    }

    fn cleanup_old(&self) {
        if self.retention_days == 0 {
            return;
        }
        let cutoff = Local::now().date_naive() - chrono::Duration::days(self.retention_days as i64);
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // Extract the first YYYY-MM-DD or YYYYMMDD found in the file name.
            let date = name
                .split(['-', '.'])
                .collect::<Vec<_>>()
                .windows(3)
                .find_map(|w| NaiveDate::parse_from_str(&w.join("-"), "%Y-%m-%d").ok())
                .or_else(|| {
                    name.split(['-', '.'])
                        .find_map(|p| NaiveDate::parse_from_str(p, "%Y%m%d").ok())
                });
            if let Some(date) = date
                && date < cutoff
            {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    pub fn write(&mut self, events: &[Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.rotate_if_needed()?;
        let f = self.files.as_mut().expect("rotated");
        for ev in events {
            let json = serde_json::to_string(ev)?;
            if let Some(w) = f.jsonl.as_mut() {
                writeln!(w, "{json}")?;
            }
            if ev.severity >= Severity::Warning || matches!(ev.kind, EventKind::RuleMatched { .. })
            {
                writeln!(f.alerts, "{json}")?;
            }
            if let Some(w) = f.text.as_mut() {
                writeln!(
                    w,
                    "{} [{:<7}] {}",
                    ev.timestamp.format("%Y-%m-%d %H:%M:%S%.3f"),
                    ev.severity,
                    ev.summary()
                )?;
            }
            if let Some(w) = f.csv.as_mut() {
                let (conn, dur) = match &ev.kind {
                    EventKind::ConnectionOpened { conn }
                    | EventKind::ListenerOpened { conn }
                    | EventKind::ListenerClosed { conn } => (Some(conn), String::new()),
                    EventKind::ConnectionClosed {
                        conn,
                        duration_secs,
                    } => (Some(conn), duration_secs.to_string()),
                    EventKind::StateChanged { conn, .. } => (Some(conn), String::new()),
                    _ => (None, String::new()),
                };
                if let Some(c) = conn {
                    writeln!(
                        w,
                        "{},{},{},{},{},{},{},{},{},{},{}",
                        ev.timestamp.to_rfc3339(),
                        ev.kind.name(),
                        c.protocol,
                        c.direction,
                        c.local,
                        c.remote.map(|r| r.to_string()).unwrap_or_default(),
                        c.state,
                        c.pid,
                        csv_escape(&c.process),
                        csv_escape(c.exe_path.as_deref().unwrap_or("")),
                        dur
                    )?;
                }
            }
        }
        flush_all(f);
        Ok(())
    }

    /// Writes a pretty-printed JSON snapshot and returns its path.
    pub fn write_snapshot(&self, snapshot: &serde_json::Value) -> Result<PathBuf> {
        let path = self.dir.join(format!(
            "snapshot-{}.json",
            Local::now().format("%Y%m%d-%H%M%S")
        ));
        fs::write(&path, serde_json::to_string_pretty(snapshot)?)?;
        Ok(path)
    }
}

fn flush_all(f: &mut DayFiles) {
    if let Some(w) = f.jsonl.as_mut() {
        let _ = w.flush();
    }
    if let Some(w) = f.text.as_mut() {
        let _ = w.flush();
    }
    if let Some(w) = f.csv.as_mut() {
        let _ = w.flush();
    }
    let _ = f.alerts.flush();
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
