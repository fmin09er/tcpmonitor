//! Desktop window built with egui.

use crate::config::Config;
use crate::model::*;
use crate::monitor::Monitor;
use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Connections,
    Applications,
    Listening,
    Events,
    Devices,
    Interfaces,
}

pub struct App {
    monitor: Monitor,
    tab: Tab,
    filter: String,
    hide_loopback: bool,
    show_udp: bool,
    direction: Option<Direction>,
    min_severity: Severity,
    event_kinds: EventFilter,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum EventFilter {
    All,
    Network,
    Processes,
    Devices,
    Rules,
}

pub fn run(cfg: Config, opengl: bool) -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        renderer: if opengl {
            eframe::Renderer::Glow
        } else {
            eframe::Renderer::Wgpu
        },
        viewport: egui::ViewportBuilder::default()
            .with_title("TCP/IP Monitor")
            .with_inner_size([1280.0, 780.0])
            .with_min_inner_size([800.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "TCP/IP Monitor",
        options,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            let monitor = Monitor::start(cfg, Box::new(move |_| ctx.request_repaint()))?;
            Ok(Box::new(App {
                monitor,
                tab: Tab::Connections,
                filter: String::new(),
                hide_loopback: true,
                show_udp: false,
                direction: None,
                min_severity: Severity::Info,
                event_kinds: EventFilter::All,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))
}

fn dir_color(d: Direction) -> Color32 {
    match d {
        Direction::Inbound => Color32::from_rgb(230, 150, 60),
        Direction::Outbound => Color32::from_rgb(90, 160, 230),
        Direction::Listening => Color32::from_rgb(170, 120, 220),
        Direction::Loopback => Color32::GRAY,
    }
}

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Info => Color32::GRAY,
        Severity::Notice => Color32::from_rgb(90, 160, 230),
        Severity::Warning => Color32::from_rgb(230, 170, 40),
        Severity::Alert => Color32::from_rgb(235, 70, 70),
    }
}

fn fmt_rate(b: f64) -> String {
    if b >= 1_048_576.0 {
        format!("{:.1} MB/s", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.1} KB/s", b / 1024.0)
    } else {
        format!("{b:.0} B/s")
    }
}

fn fmt_bytes(b: u64) -> String {
    let b = b as f64;
    if b >= 1_073_741_824.0 {
        format!("{:.2} GB", b / 1_073_741_824.0)
    } else if b >= 1_048_576.0 {
        format!("{:.1} MB", b / 1_048_576.0)
    } else {
        format!("{:.1} KB", b / 1024.0)
    }
}

/// Generic text table. Each row is a list of cells and an optional colour for the row text.
/// `headers` pairs each column title with its initial width; the last column takes the rest.
fn table(
    ui: &mut egui::Ui,
    id: &str,
    headers: &[(&str, f32)],
    rows: &[(Vec<String>, Option<Color32>)],
) {
    let mut tb = TableBuilder::new(ui)
        .id_salt(id)
        .striped(true)
        .resizable(true)
        .auto_shrink([false, false])
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
    for (i, (_, w)) in headers.iter().enumerate() {
        tb = if i + 1 == headers.len() {
            tb.column(Column::remainder().at_least(80.0).clip(true))
        } else {
            tb.column(Column::initial(*w).at_least(30.0).clip(true))
        };
    }
    tb.header(22.0, |mut h| {
        for (title, _) in headers {
            h.col(|ui| {
                ui.strong(*title);
            });
        }
    })
    .body(|body| {
        body.rows(18.0, rows.len(), |mut row| {
            let (cells, color) = &rows[row.index()];
            for cell in cells {
                row.col(|ui| {
                    let mut t = RichText::new(cell).monospace();
                    if let Some(c) = color {
                        t = t.color(*c);
                    }
                    ui.add(egui::Label::new(t).truncate()).on_hover_text(cell);
                });
            }
        });
    });
}

impl App {
    fn matches(&self, c: &Connection) -> bool {
        if self.hide_loopback && c.direction == Direction::Loopback {
            return false;
        }
        if !self.show_udp && c.protocol == Protocol::Udp {
            return false;
        }
        if let Some(d) = self.direction
            && c.direction != d
        {
            return false;
        }
        if self.filter.is_empty() {
            return true;
        }
        let f = self.filter.to_lowercase();
        c.process.to_lowercase().contains(&f)
            || c.pid.to_string() == f
            || c.local.to_string().contains(&f)
            || c.remote
                .map(|r| r.to_string().contains(&f))
                .unwrap_or(false)
            || c.exe_path
                .as_deref()
                .map(|p| p.to_lowercase().contains(&f))
                .unwrap_or(false)
            || c.state.to_string().to_lowercase().contains(&f)
    }

    fn conn_filters(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("process, pid, ip, port, state…")
                    .desired_width(260.0),
            );
            if ui.button("✖").on_hover_text("Clear filter").clicked() {
                self.filter.clear();
            }
            ui.separator();
            ui.checkbox(&mut self.hide_loopback, "Hide loopback");
            ui.checkbox(&mut self.show_udp, "Show UDP");
            ui.separator();
            ui.selectable_value(&mut self.direction, None, "All");
            ui.selectable_value(&mut self.direction, Some(Direction::Inbound), "Inbound");
            ui.selectable_value(&mut self.direction, Some(Direction::Outbound), "Outbound");
            ui.selectable_value(&mut self.direction, Some(Direction::Listening), "Listening");
        });
    }

    fn connections_tab(&mut self, ui: &mut egui::Ui) {
        self.conn_filters(ui);
        let rows: Vec<_> = {
            let s = self.monitor.shared.read();
            s.connections
                .iter()
                .filter(|c| {
                    c.direction != Direction::Listening
                        || self.direction == Some(Direction::Listening)
                })
                .filter(|c| self.matches(c))
                .map(|c| {
                    (
                        vec![
                            c.first_seen.format("%H:%M:%S").to_string(),
                            c.protocol.to_string(),
                            c.direction.to_string(),
                            c.local.to_string(),
                            c.remote
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| "*".into()),
                            c.state.to_string(),
                            c.pid.to_string(),
                            c.process.clone(),
                            c.exe_path.clone().unwrap_or_default(),
                        ],
                        Some(dir_color(c.direction)),
                    )
                })
                .collect()
        };
        ui.label(format!("{} connections", rows.len()));
        table(
            ui,
            "conns",
            &[
                ("Since", 70.0),
                ("Proto", 45.0),
                ("Direction", 80.0),
                ("Local", 190.0),
                ("Remote", 190.0),
                ("State", 105.0),
                ("PID", 55.0),
                ("Process", 160.0),
                ("Path", 0.0),
            ],
            &rows,
        );
    }

    fn listening_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.filter);
            ui.checkbox(&mut self.show_udp, "Show UDP");
            ui.checkbox(&mut self.hide_loopback, "Hide loopback-only");
        });
        ui.label(RichText::new("Ports bound to 0.0.0.0 / [::] are reachable from other computers if the firewall allows it.").small());
        let rows: Vec<_> = {
            let s = self.monitor.shared.read();
            let f = self.filter.to_lowercase();
            let mut v: Vec<&Connection> = s
                .connections
                .iter()
                .filter(|c| c.direction == Direction::Listening)
                .filter(|c| self.show_udp || c.protocol == Protocol::Tcp)
                .filter(|c| !self.hide_loopback || !is_loopback(&c.local.ip()))
                .filter(|c| {
                    f.is_empty()
                        || c.process.to_lowercase().contains(&f)
                        || c.local.to_string().contains(&f)
                })
                .collect();
            v.sort_by_key(|c| (c.local.port(), c.protocol));
            v.into_iter()
                .map(|c| {
                    let exposed = c.local.ip().is_unspecified() || !is_loopback(&c.local.ip());
                    (
                        vec![
                            c.protocol.to_string(),
                            c.local.port().to_string(),
                            c.local.ip().to_string(),
                            if exposed {
                                "network".into()
                            } else {
                                "local only".into()
                            },
                            c.pid.to_string(),
                            c.process.clone(),
                            c.exe_path.clone().unwrap_or_default(),
                        ],
                        Some(if exposed {
                            Color32::from_rgb(230, 150, 60)
                        } else {
                            Color32::GRAY
                        }),
                    )
                })
                .collect()
        };
        ui.label(format!("{} listening sockets", rows.len()));
        table(
            ui,
            "listen",
            &[
                ("Proto", 45.0),
                ("Port", 55.0),
                ("Address", 160.0),
                ("Exposure", 85.0),
                ("PID", 55.0),
                ("Process", 170.0),
                ("Path", 0.0),
            ],
            &rows,
        );
    }

    fn applications_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.filter);
            ui.checkbox(&mut self.hide_loopback, "Hide loopback");
        });
        #[derive(Default)]
        struct Agg {
            pids: BTreeSet<u32>,
            path: String,
            user: String,
            inbound: usize,
            outbound: usize,
            listening: usize,
            remotes: BTreeSet<String>,
        }
        let mut apps: BTreeMap<String, Agg> = BTreeMap::new();
        {
            let s = self.monitor.shared.read();
            let f = self.filter.to_lowercase();
            for c in &s.connections {
                if self.hide_loopback && c.direction == Direction::Loopback {
                    continue;
                }
                if !f.is_empty()
                    && !c.process.to_lowercase().contains(&f)
                    && !c
                        .exe_path
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&f)
                {
                    continue;
                }
                let a = apps.entry(c.process.clone()).or_default();
                a.pids.insert(c.pid);
                if a.path.is_empty() {
                    a.path = c.exe_path.clone().unwrap_or_default();
                }
                if a.user.is_empty() {
                    a.user = s
                        .processes
                        .get(&c.pid)
                        .and_then(|p| p.user.clone())
                        .unwrap_or_default();
                }
                match c.direction {
                    Direction::Inbound => a.inbound += 1,
                    Direction::Outbound => a.outbound += 1,
                    Direction::Listening => a.listening += 1,
                    Direction::Loopback => {}
                }
                if let Some(r) = c.remote_ip()
                    && c.direction != Direction::Loopback
                {
                    a.remotes.insert(r.to_string());
                }
            }
        }
        let mut list: Vec<_> = apps.into_iter().collect();
        list.sort_by_key(|(_, a)| std::cmp::Reverse(a.inbound + a.outbound));
        ui.label(format!("{} applications using the network", list.len()));
        let rows: Vec<_> = list
            .into_iter()
            .map(|(name, a)| {
                let color = if a.inbound > 0 {
                    Some(dir_color(Direction::Inbound))
                } else {
                    None
                };
                (
                    vec![
                        name,
                        a.pids
                            .iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(","),
                        a.user,
                        a.outbound.to_string(),
                        a.inbound.to_string(),
                        a.listening.to_string(),
                        a.remotes.len().to_string(),
                        a.remotes.into_iter().take(12).collect::<Vec<_>>().join(" "),
                        a.path,
                    ],
                    color,
                )
            })
            .collect();
        table(
            ui,
            "apps",
            &[
                ("Application", 170.0),
                ("PIDs", 90.0),
                ("User", 110.0),
                ("Out", 40.0),
                ("In", 40.0),
                ("Listen", 50.0),
                ("Hosts", 45.0),
                ("Remote hosts", 330.0),
                ("Path", 0.0),
            ],
            &rows,
        );
    }

    fn events_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.filter);
            ui.separator();
            ui.label("Min severity:");
            for s in [
                Severity::Info,
                Severity::Notice,
                Severity::Warning,
                Severity::Alert,
            ] {
                ui.selectable_value(&mut self.min_severity, s, s.to_string());
            }
            ui.separator();
            for (k, label) in [
                (EventFilter::All, "All"),
                (EventFilter::Network, "Network"),
                (EventFilter::Processes, "Processes"),
                (EventFilter::Devices, "Devices"),
                (EventFilter::Rules, "Alerts/Rules"),
            ] {
                ui.selectable_value(&mut self.event_kinds, k, label);
            }
        });
        let rows: Vec<_> = {
            let s = self.monitor.shared.read();
            let f = self.filter.to_lowercase();
            s.recent_events
                .iter()
                .rev()
                .filter(|e| e.severity >= self.min_severity)
                .filter(|e| match self.event_kinds {
                    EventFilter::All => true,
                    EventFilter::Network => matches!(
                        e.kind,
                        EventKind::ConnectionOpened { .. }
                            | EventKind::ConnectionClosed { .. }
                            | EventKind::StateChanged { .. }
                            | EventKind::ListenerOpened { .. }
                            | EventKind::ListenerClosed { .. }
                            | EventKind::InterfaceUp { .. }
                            | EventKind::InterfaceDown { .. }
                            | EventKind::AppFirstNetworkActivity { .. }
                    ),
                    EventFilter::Processes => matches!(
                        e.kind,
                        EventKind::ProcessStarted { .. }
                            | EventKind::ProcessExited { .. }
                            | EventKind::AppFirstNetworkActivity { .. }
                    ),
                    EventFilter::Devices => matches!(
                        e.kind,
                        EventKind::DeviceConnected { .. } | EventKind::DeviceRemoved { .. }
                    ),
                    EventFilter::Rules => matches!(
                        e.kind,
                        EventKind::RuleMatched { .. } | EventKind::Error { .. }
                    ),
                })
                .map(|e| (e, e.summary()))
                .filter(|(_, sum)| f.is_empty() || sum.to_lowercase().contains(&f))
                .take(5000)
                .map(|(e, sum)| {
                    (
                        vec![
                            e.timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                            e.severity.to_string(),
                            e.kind.name().to_string(),
                            sum,
                        ],
                        Some(sev_color(e.severity)),
                    )
                })
                .collect()
        };
        ui.label(format!("{} events shown (newest first)", rows.len()));
        table(
            ui,
            "events",
            &[
                ("Time", 150.0),
                ("Severity", 70.0),
                ("Event", 180.0),
                ("Details", 0.0),
            ],
            &rows,
        );
    }

    fn devices_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.filter);
        });
        let rows: Vec<_> = {
            let s = self.monitor.shared.read();
            let f = self.filter.to_lowercase();
            s.devices
                .iter()
                .filter(|d| {
                    f.is_empty()
                        || d.name.to_lowercase().contains(&f)
                        || d.class.to_lowercase().contains(&f)
                        || d.bus.to_lowercase().contains(&f)
                        || d.instance_id.to_lowercase().contains(&f)
                })
                .map(|d| {
                    let removable = matches!(
                        d.bus.to_uppercase().as_str(),
                        "USB" | "USBSTOR" | "BTHENUM" | "BTH" | "SWD" | "HID"
                    );
                    (
                        vec![
                            d.class.clone(),
                            d.name.clone(),
                            d.bus.clone(),
                            d.manufacturer.clone(),
                            d.instance_id.clone(),
                        ],
                        if removable {
                            Some(Color32::from_rgb(90, 160, 230))
                        } else {
                            None
                        },
                    )
                })
                .collect()
        };
        ui.label(format!("{} devices present (USB / Bluetooth highlighted). Plug-in and removal events are logged.", rows.len()));
        table(
            ui,
            "devices",
            &[
                ("Class", 120.0),
                ("Name", 280.0),
                ("Bus", 80.0),
                ("Manufacturer", 170.0),
                ("Instance ID", 0.0),
            ],
            &rows,
        );
    }

    fn interfaces_tab(&mut self, ui: &mut egui::Ui) {
        let rows: Vec<_> = {
            let s = self.monitor.shared.read();
            s.interfaces
                .iter()
                .map(|i| {
                    (
                        vec![
                            i.name.clone(),
                            i.mac.clone(),
                            fmt_rate(i.rx_rate),
                            fmt_rate(i.tx_rate),
                            fmt_bytes(i.rx_bytes_total),
                            fmt_bytes(i.tx_bytes_total),
                            i.addresses.join("  "),
                        ],
                        None,
                    )
                })
                .collect()
        };
        table(
            ui,
            "ifaces",
            &[
                ("Interface", 200.0),
                ("MAC", 140.0),
                ("Download", 90.0),
                ("Upload", 90.0),
                ("Total in", 90.0),
                ("Total out", 90.0),
                ("Addresses", 0.0),
            ],
            &rows,
        );
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui.ctx().request_repaint_after(Duration::from_millis(1000));

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let s = self.monitor.shared.read();
                ui.heading("TCP/IP Monitor");
                ui.separator();
                ui.label(format!("Host: {}", s.host));
                if s.elevated {
                    ui.colored_label(Color32::from_rgb(90, 190, 90), "Administrator");
                } else {
                    ui.colored_label(Color32::from_rgb(230, 170, 40), "⚠ Not administrator – some owners hidden")
                        .on_hover_text("Right-click the program and choose 'Run as administrator' to see every process.");
                }
                ui.separator();
                let open = s.connections.iter().filter(|c| c.direction != Direction::Listening).count();
                ui.label(format!("Connections: {open}"));
                ui.label(format!("Events: {}", s.events_total));
                ui.colored_label(
                    if s.alerts_total > 0 { sev_color(Severity::Warning) } else { Color32::GRAY },
                    format!("Alerts: {}", s.alerts_total),
                );
                ui.label(format!("Poll: {} ms", s.last_poll_ms));
            });
            ui.horizontal(|ui| {
                let paused = self.monitor.is_paused();
                if ui.button(if paused { "▶ Resume" } else { "⏸ Pause" }).clicked() {
                    self.monitor.set_paused(!paused);
                }
                if ui.button("📷 Save snapshot").on_hover_text("Write every process, connection, device and interface to a JSON file").clicked() {
                    self.monitor.request_snapshot();
                }
                let (dir, snap, err) = {
                    let s = self.monitor.shared.read();
                    (s.log_dir.clone(), s.last_snapshot.clone(), s.last_error.clone())
                };
                if ui.button("📂 Open log folder").clicked() {
                    open_folder(&dir);
                }
                ui.label(RichText::new(format!("Logs: {}", dir.display())).small());
                if let Some(p) = snap {
                    ui.label(RichText::new(format!("Last snapshot: {}", p.file_name().unwrap_or_default().to_string_lossy())).small());
                }
                if let Some(e) = err {
                    ui.colored_label(sev_color(Severity::Alert), e);
                }
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                for (t, label) in [
                    (Tab::Connections, "🔗 Connections"),
                    (Tab::Applications, "🗔 Applications"),
                    (Tab::Listening, "👂 Listening ports"),
                    (Tab::Events, "📜 Events & alerts"),
                    (Tab::Devices, "🔌 Devices"),
                    (Tab::Interfaces, "🖧 Network interfaces"),
                ] {
                    ui.selectable_value(&mut self.tab, t, label);
                }
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default_margins().show(ui, |ui| match self.tab {
            Tab::Connections => self.connections_tab(ui),
            Tab::Applications => self.applications_tab(ui),
            Tab::Listening => self.listening_tab(ui),
            Tab::Events => self.events_tab(ui),
            Tab::Devices => self.devices_tab(ui),
            Tab::Interfaces => self.interfaces_tab(ui),
        });
    }
}

fn open_folder(dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(dir);
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(dir).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
}
