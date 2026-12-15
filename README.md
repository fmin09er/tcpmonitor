# TCP/IP Monitor for Windows

A Windows desktop app, written in Rust, that watches everything on the computer that talks to the
network or is plugged into it. It writes log files that you can use later for security analysis.

**What it monitors**

| Area | What you get |
|---|---|
| **TCP/IP connections** | Every TCP and UDP socket, IPv4 and IPv6, with the program that owns it. Each connection is marked **inbound** (someone connected *to* this PC), **outbound** (this PC connected *out*), **listening** or **loopback**. Opens, closes and (optionally) state changes are logged, with how long each connection lasted. |
| **Applications** | One row per program, showing its in/out/listening connection counts, the remote hosts it talks to, its user and its path. The log records the first time each program uses the network, plus process starts and exits with command lines. |
| **Listening ports** | Which programs accept connections, and whether each port can be reached from the network or only from this PC. |
| **Devices** | All Plug and Play devices (USB drives, phones, Bluetooth, HID, network adapters, ...). Plug-in and removal are logged. Storage, phones and new network adapters are logged as warnings. |
| **Network interfaces** | Adapters, addresses, MAC addresses and live upload/download speed. Adapters that appear or disappear (VPN, tethering, rogue Wi-Fi) are logged. |
| **Detection rules** | Blocklisted IPs/CIDRs, suspicious ports (4444, 31337, 3389, ...), new listening ports, inbound connections from the public internet, LOLBins (powershell, mshta, rundll32, certutil, ...) using the network, programs running from Temp/Downloads/AppData that use the network, and processes holding an unusual number of connections. |

## Download / build

### Option A: GitHub Actions (no tools needed)
Every push runs `.github/workflows/build.yml`. Open the run under **Actions** and download the
**tcpmonitor-windows-x64** artifact, which contains `tcpmonitor.exe`.

### Option B: build on Windows
1. Install Rust from https://rustup.rs (choose the default MSVC toolchain and let it install the Visual Studio Build Tools).
2. Run:
   ```bash
   cargo build --release
   ```
3. The program is at `target\release\tcpmonitor.exe`. It is a single file with no installer.

## Usage

> **Run as administrator.** Without admin rights, Windows hides the owner of some system sockets
> and the path of protected processes. The top bar of the window shows whether the app is elevated.

| Command | What it does |
|---|---|
| `tcpmonitor.exe` | Opens the window (tabs: Connections, Applications, Listening ports, Events & alerts, Devices, Network interfaces). Monitoring and logging run while it is open. |
| `tcpmonitor.exe run` | Runs without a window and only logs; events are echoed to the console. Stop with Ctrl+C. Add `--quiet` to stop the echo, or `--min-severity warning` to echo only warnings and alerts. |
| `tcpmonitor.exe snapshot` | Prints the current TCP connections once (`--all` adds UDP and loopback, `--json` prints JSON). |
| `tcpmonitor.exe init-config` | Writes a default config file to `%ProgramData%\TcpMonitor\config.toml`. |

Options for every command: `--config <file>`, `--log-dir <folder>`, `--interval <ms>`, and
`--opengl` (use this if the window doesn't open, e.g. in some VMs or RDP sessions).

### Monitor all the time (run at boot as SYSTEM)
From an elevated Command Prompt (change the path to wherever you keep the exe):
```bash
schtasks /create /tn "TcpMonitor" /sc onstart /ru SYSTEM /rl HIGHEST /tr "\"C:\Program Files\TcpMonitor\tcpmonitor.exe\" run --quiet"
```
To remove it:
```bash
schtasks /delete /tn "TcpMonitor" /f
```

## Log files

The default folder is `C:\ProgramData\TcpMonitor\logs`. Files rotate daily and are deleted after
`retention_days` (90 by default).

| File | Contents |
|---|---|
| `events-YYYY-MM-DD.jsonl` | Every event as one JSON object per line. Import this into Splunk, Elastic, Sentinel or Graylog, or query it with `jq` or PowerShell. |
| `events-YYYY-MM-DD.log` | The same events as readable text. |
| `alerts-YYYY-MM-DD.jsonl` | Only rule hits and warnings, for quick triage. |
| `connections-YYYY-MM-DD.csv` | Connection and listener open/close events, for Excel. |
| `snapshot-YYYYMMDD-HHMMSS.json` | Full state (processes with command lines, sockets, devices, interfaces), written at startup and when you click **Save snapshot**. |

Example JSONL line:
```json
{"timestamp":"2026-12-15T13:23:53.10+01:00","severity":"info","host":"PC-01","kind":"connection_opened","conn":{"protocol":"TCP","local":"192.168.1.20:52144","remote":"93.184.216.34:443","state":"ESTABLISHED","direction":"outbound","pid":8812,"process":"chrome.exe","exe_path":"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe","first_seen":"...","last_seen":"..."}}
```

Event `kind` values: `monitor_started`, `monitor_stopped`, `connection_opened`, `connection_closed`,
`state_changed`, `listener_opened`, `listener_closed`, `process_started`, `process_exited`,
`app_first_network_activity`, `device_connected`, `device_removed`, `interface_up`,
`interface_down`, `rule_matched`, `error`.

Example PowerShell queries:
```powershell
# Every outbound remote host, with a count, for one day
Get-Content events-2026-12-15.jsonl | ConvertFrom-Json |
  Where-Object { $_.kind -eq 'connection_opened' -and $_.conn.direction -eq 'outbound' } |
  Group-Object { $_.conn.remote.Split(':')[0] } | Sort-Object Count -Descending

# All alerts
Get-Content alerts-2026-12-15.jsonl | ConvertFrom-Json | Format-Table timestamp, rule, detail -Wrap
```

## Configuration

See `config.example.toml`. Copy it to `%ProgramData%\TcpMonitor\config.toml` or pass `--config`.
The main settings are:

* `poll_interval_ms`: how often sockets are read (default 1000).
* `log_loopback`, `log_udp`, `log_state_changes`, `log_process_events`: control how much is logged.
* `[rules] blocklist` / `blocklist_file`: IPs or CIDRs that raise an **ALERT**. The file takes one per line and `#` comments, so threat-intel feeds work.
* `[rules] watched_processes` / `trusted_processes`: programs to flag, or to never flag.
* `[rules] suspicious_ports`, `alert_new_listener`, `alert_inbound_public`, `max_connections_per_process`, `alert_user_writable_path`.

## How it works / limitations

* Sockets come from the Windows IP Helper API (`GetExtendedTcpTable` / `GetExtendedUdpTable` with
  owning PIDs), devices from SetupAPI, and processes and interfaces from `sysinfo`. No driver is installed
  and no packets are captured, so the app is safe to run on production machines.
* The app polls once per interval, so a connection that opens and closes between two polls (in
  under ~1 second by default) can be missed. Lower `poll_interval_ms` (e.g. 250) for more coverage. To
  capture every packet, run it alongside a packet capture (Wireshark or `pktmon`) or Sysmon event ID 3.
* UDP has no connections. A UDP socket is shown as a bound/listening port, without the hosts it sends to.
* Windows hands sockets in `TIME_WAIT` to PID 0. The app keeps the original owner for connections
  it saw being opened.

## Development

The code builds and runs on Linux too, reading `/proc/net` and `/sys/bus/usb`, so you can work on
the engine without Windows:
```bash
cargo test
```
```bash
cargo clippy --all-targets --target x86_64-pc-windows-gnu
```

Source layout: `src/platform/windows.rs` (Win32 collectors), `src/monitor.rs` (diff engine),
`src/rules.rs` (detections), `src/logger.rs` (log files), `src/gui.rs` (egui window),
`src/main.rs` (CLI).
