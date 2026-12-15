// Release builds are GUI-subsystem executables (no console window pops up when double-clicked).
// Command-line modes re-attach to the console of the shell that started them.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod config;
mod gui;
mod logger;
mod model;
mod monitor;
mod platform;
mod rules;

use clap::{Parser, Subcommand};
use config::Config;
use model::{Direction, Severity};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Parser)]
#[command(
    name = "tcpmonitor",
    version,
    about = "Monitor TCP/IP connections, applications and devices on Windows and log them for security analysis"
)]
struct Cli {
    /// Configuration file (default: %ProgramData%\TcpMonitor\config.toml).
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Override the folder that receives log files.
    #[arg(short, long, global = true)]
    log_dir: Option<PathBuf>,
    /// Override the polling interval in milliseconds.
    #[arg(short, long, global = true)]
    interval: Option<u64>,
    /// Draw the window with OpenGL instead of DirectX/Vulkan (use if the window fails to open,
    /// e.g. in some virtual machines or remote desktop sessions).
    #[arg(long, global = true)]
    opengl: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the graphical monitor (default).
    Gui,
    /// Run without a window and only write logs (for Task Scheduler / servers). Stop with Ctrl+C.
    Run {
        /// Do not echo events to the console.
        #[arg(short, long)]
        quiet: bool,
        /// Only echo events at or above this severity: info, notice, warning, alert.
        #[arg(long, default_value = "info")]
        min_severity: String,
    },
    /// Print the current connections once and exit.
    Snapshot {
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Include loopback and UDP sockets.
        #[arg(short, long)]
        all: bool,
    },
    /// Write a default configuration file you can edit.
    InitConfig {
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
}

fn main() {
    let cli = Cli::parse_from(std::env::args_os());
    if let Err(e) = real_main(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn attach_console() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_console() {}

fn real_main(cli: Cli) -> anyhow::Result<()> {
    if !matches!(cli.command, None | Some(Cmd::Gui)) {
        attach_console();
    }
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(config::default_config_path);
    let mut cfg = Config::load(&config_path)?;
    if let Some(d) = cli.log_dir {
        cfg.log_dir = d;
    }
    if let Some(i) = cli.interval {
        cfg.poll_interval_ms = i;
    }

    match cli.command.unwrap_or(Cmd::Gui) {
        Cmd::Gui => gui::run(
            cfg,
            cli.opengl || std::env::var_os("TCPMONITOR_OPENGL").is_some(),
        ),
        Cmd::InitConfig { force } => {
            if config_path.exists() && !force {
                anyhow::bail!(
                    "{} already exists (use --force to overwrite)",
                    config_path.display()
                );
            }
            Config::default().save(&config_path)?;
            println!("wrote {}", config_path.display());
            Ok(())
        }
        Cmd::Snapshot { json, all } => snapshot(cfg, json, all),
        Cmd::Run {
            quiet,
            min_severity,
        } => run_headless(cfg, quiet, &min_severity),
    }
}

fn run_headless(cfg: Config, quiet: bool, min: &str) -> anyhow::Result<()> {
    let min = match min.to_lowercase().as_str() {
        "info" => Severity::Info,
        "notice" => Severity::Notice,
        "warning" | "warn" => Severity::Warning,
        "alert" => Severity::Alert,
        other => anyhow::bail!("unknown severity '{other}'"),
    };
    println!("Logging to {}  (Ctrl+C to stop)", cfg.log_dir.display());
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    ctrlc::set_handler(move || s.store(true, Ordering::SeqCst))?;
    let mut monitor = monitor::Monitor::start(
        cfg,
        Box::new(move |events| {
            if quiet {
                return;
            }
            for e in events.iter().filter(|e| e.severity >= min) {
                println!(
                    "{} [{:<7}] {}",
                    e.timestamp.format("%H:%M:%S"),
                    e.severity,
                    e.summary()
                );
            }
        }),
    )?;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    monitor.stop();
    println!("stopped");
    Ok(())
}

fn snapshot(cfg: Config, json: bool, all: bool) -> anyhow::Result<()> {
    let mut engine = monitor::Engine::new_without_logging(cfg)?;
    engine.poll();
    if json {
        println!("{}", serde_json::to_string_pretty(&engine.snapshot_json())?);
        return Ok(());
    }
    let mut conns = engine.connections();
    conns.retain(|c| {
        all || (c.direction != Direction::Loopback && c.protocol == model::Protocol::Tcp)
    });
    conns.sort_by(|a, b| {
        (a.direction as u8, &a.process, a.local).cmp(&(b.direction as u8, &b.process, b.local))
    });
    println!(
        "{:<5} {:<10} {:<46} {:<46} {:<12} {:>7}  PROCESS",
        "PROTO", "DIRECTION", "LOCAL", "REMOTE", "STATE", "PID"
    );
    for c in &conns {
        println!(
            "{:<5} {:<10} {:<46} {:<46} {:<12} {:>7}  {}",
            c.protocol.to_string(),
            c.direction.to_string(),
            c.local.to_string(),
            c.remote
                .map(|r| r.to_string())
                .unwrap_or_else(|| "*".into()),
            c.state.to_string(),
            c.pid,
            c.process
        );
    }
    println!("{} sockets", conns.len());
    if !engine.elevated {
        eprintln!("note: run as administrator to see the owners of all sockets");
    }
    Ok(())
}
