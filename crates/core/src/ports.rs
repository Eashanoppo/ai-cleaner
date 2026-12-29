//! Live OS listening-port inspection, dev-server classification, hard
//! exclusions, proxy-owner reporting, TOCTOU-guarded termination, and
//! supervisor re-bind detection.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) — delegates OS FFI to `crate::sys`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::error::{CleanerError, Result};
use crate::lock::unix_now_secs;
use crate::sys::{self, RawSocketListener, SocketProtocol};

/// Minimum score required to classify a listening process as a killable dev server.
pub const DEV_SERVER_SCORE_THRESHOLD: i32 = 3;

/// Uptime threshold (30 minutes = 1800 seconds) contributing +1 classification signal.
pub const DEV_UPTIME_THRESHOLD_SECS: u64 = 1_800;

/// Graceful shutdown wait before escalating to force-kill (5 seconds).
pub const GRACEFUL_WAIT_SECS: u64 = 5;

/// Post-kill window (5 seconds) to detect supervised process re-bind (`pm2`/`nodemon`).
pub const SUPERVISOR_REBIND_WINDOW_SECS: u64 = 5;

/// Hard-excluded AI agents and language servers — NEVER flag, NEVER kill.
pub const HARD_EXCLUDED_PATTERNS: &[&str] = &[
    "claude",
    "cursor",
    "cursor-agent",
    "opencode",
    "antigravity",
    "mcp",
    "tsserver",
    "typescript-language-server",
    "rust-analyzer",
    "pylance",
    "jedi",
    "gopls",
    "zls",
    "sumneko",
    "volar",
    "tailwindcss-language-server",
    "copilot",
    "codeium",
    "tabnine",
    "augment",
    "continue",
    "aider",
    "devin",
];

/// AI agent state directory names whose processes must never be touched.
const AGENT_STATE_DIR_NAMES: &[&str] = &[
    ".claude",
    ".cursor",
    ".opencode",
    ".gemini",
    ".aider",
    ".continue",
    ".codeium",
    ".copilot",
    ".windsurf",
    ".antigravity",
];

/// Proxy / container / WSL forwarder executables reported instead of killed.
const PROXY_OWNER_PATTERNS: &[&str] = &[
    "com.docker.backend",
    "wslrelay",
    "wslhost",
    "vmmem",
    "vpnkit",
    "tailscaled",
    "wireguard",
    "cloudflared",
    "ngrok",
    "mitmproxy",
    "clash",
    "proxifier",
];

/// Dev-server command-line keywords (+2).
const DEV_CMDLINE_PATTERNS: &[&str] = &[
    "vite", "next", "nuxt", "astro", "serve", "dev", "uvicorn", "gunicorn", "flask", "rails",
    "puma", "webpack", "turbo", "expo", "sanity",
];

/// Language runtime names (+1).
const RUNTIME_NAMES: &[&str] = &["node", "python", "python3", "ruby", "deno", "bun"];

/// Interactive shell names for parent-is-shell-in-project (+1).
const SHELL_NAMES: &[&str] = &[
    "bash",
    "zsh",
    "sh",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "wt",
    "nu",
    "elvish",
];

/// Network exposure classification for a bound listener address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketExposure {
    /// Bound strictly to loopback (`127.0.0.0/8` or `::1`).
    Loopback,
    /// Bound to wildcard (`0.0.0.0` or `::`) — exposed beyond loopback!
    WildcardExposed,
    /// Bound to a specific non-loopback network interface IP.
    Interface,
}

impl std::fmt::Display for SocketExposure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Loopback => write!(f, "loopback"),
            Self::WildcardExposed => write!(f, "wildcard (exposed beyond loopback)"),
            Self::Interface => write!(f, "interface"),
        }
    }
}

/// Classification outcome for a live listening socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListenerDisposition {
    DevServer,
    ProxyForwarded { message: String },
    Excluded { reason: String },
    NonDevListener { score: i32 },
}

/// Complete inspected listener row returned by `inspect_ports()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortListenerEntry {
    pub protocol: SocketProtocol,
    pub local_ip: IpAddr,
    pub port: u16,
    pub exposure: SocketExposure,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub cmdline: String,
    pub cwd: Option<PathBuf>,
    pub project_root: Option<PathBuf>,
    pub start_time: u64,
    pub age_secs: u64,
    /// Approximate RSS memory in bytes (shared memory pages are counted per process).
    pub approx_ram_bytes: u64,
    pub score: i32,
    pub signals: Vec<String>,
    pub disposition: ListenerDisposition,
}

/// Complete report returned by `ai-cleaner ports [--json]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortsReport {
    pub dev_servers: Vec<PortListenerEntry>,
    pub proxy_forwarded: Vec<PortListenerEntry>,
    pub other_listeners: Vec<PortListenerEntry>,
    pub excluded_count: usize,
    pub ram_note: String,
}

/// Snapshot captured at user confirmation time for TOCTOU PID-reuse guarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillTargetSnapshot {
    pub port: u16,
    pub protocol: SocketProtocol,
    pub pid: u32,
    pub process_name: String,
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
    pub start_time: u64,
    pub cmdline: String,
    pub project_root: Option<PathBuf>,
    pub age_secs: u64,
}

/// Outcome of `ai-cleaner kill <port>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillReport {
    pub port: u16,
    pub pid: u32,
    pub process_name: String,
    pub project_root: Option<PathBuf>,
    pub graceful_succeeded: bool,
    pub escalated_force: bool,
    pub supervised_rebound: bool,
    pub message: String,
}

/// Classify IP exposure (`::1`/`127.x` vs `0.0.0.0`/`::` wildcard vs specific interface).
pub fn classify_ip_exposure(ip: IpAddr) -> SocketExposure {
    if ip.is_unspecified() {
        SocketExposure::WildcardExposed
    } else if ip.is_loopback() {
        SocketExposure::Loopback
    } else {
        SocketExposure::Interface
    }
}

/// Parse `/proc/net/tcp` / `/proc/net/tcp6` style hex address+port strings (pure helper for cross-platform tests).
pub fn parse_linux_hex_socket(hex_addr_port: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let (addr_hex, port_hex) = hex_addr_port.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        Some((IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())), port))
    } else if addr_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    } else {
        None
    }
}

/// Inspect all live OS listening sockets, apply hard exclusions, proxy detection,
/// and dev-server scoring against `known_projects`.
pub fn inspect_ports(known_projects: &[PathBuf]) -> PortsReport {
    let raw_sockets = sys::list_listening_sockets();
    inspect_raw_sockets(&raw_sockets, known_projects)
}

/// Classify a slice of raw OS socket listeners against the live process table.
pub fn inspect_raw_sockets(
    raw_sockets: &[RawSocketListener],
    known_projects: &[PathBuf],
) -> PortsReport {
    let Ok(mut sys_proc) = System::new() else {
        return PortsReport {
            ram_note:
                "RAM values are approximate RSS (shared memory pages are counted per process)"
                    .to_string(),
            ..Default::default()
        };
    };
    sys_proc.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::everything().with_cmd(UpdateKind::Always),
    );

    let self_pid = std::process::id();
    let excluded_pid_tree = collect_self_pid_tree(&sys_proc, self_pid);
    let current_user = sys_proc
        .process(Pid::from_u32(self_pid))
        .and_then(|p| p.user_id().cloned());
    let now_secs = unix_now_secs();

    let mut report = PortsReport {
        ram_note: "RAM values are approximate RSS (shared memory pages are counted per process)"
            .to_string(),
        ..Default::default()
    };

    // Deduplicate identical `(protocol, local_ip, port, pid)` tuples.
    let mut seen: HashSet<(SocketProtocol, IpAddr, u16, u32)> = HashSet::new();

    for sock in raw_sockets {
        if sock.protocol != SocketProtocol::Tcp {
            continue;
        }
        if !seen.insert((sock.protocol, sock.local_ip, sock.port, sock.pid)) {
            continue;
        }

        let exposure = classify_ip_exposure(sock.local_ip);
        let proc_info = sys_proc.process(Pid::from_u32(sock.pid));
        let (os_start, os_image) = sys::query_process_times_and_image(sock.pid);

        let process_name = proc_info
            .map(|p| p.name().to_string_lossy().to_string())
            .or_else(|| {
                os_image
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
            })
            .unwrap_or_else(|| format!("pid-{}", sock.pid));

        let exe_path = proc_info
            .and_then(|p| p.exe().map(Path::to_path_buf))
            .or(os_image);

        let cmdline = proc_info
            .map(|p| {
                p.cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        let cwd = proc_info.and_then(|p| p.cwd().map(Path::to_path_buf));
        let start_time = os_start
            .or_else(|| proc_info.map(|p| p.start_time()))
            .unwrap_or(now_secs);
        let age_secs = now_secs.saturating_sub(start_time);
        let approx_ram_bytes = proc_info.map(|p| p.memory()).unwrap_or(0);
        let parent_pid = proc_info.and_then(|p| p.parent().map(|pp| pp.as_u32()));
        let proc_user = proc_info.and_then(|p| p.user_id().cloned());

        let project_root = cwd
            .as_deref()
            .and_then(|c| find_matching_project(c, known_projects));

        // 1. Proxy owner check (com.docker.backend, wslrelay, wslhost, VPN/proxy).
        if let Some(proxy_name) = detect_proxy_owner(&process_name, exe_path.as_deref()) {
            report.proxy_forwarded.push(PortListenerEntry {
                protocol: sock.protocol,
                local_ip: sock.local_ip,
                port: sock.port,
                exposure,
                pid: sock.pid,
                process_name,
                exe_path,
                cmdline,
                cwd,
                project_root,
                start_time,
                age_secs,
                approx_ram_bytes,
                score: 0,
                signals: vec!["proxy_owner".to_string()],
                disposition: ListenerDisposition::ProxyForwarded {
                    message: format!(
                        "port forwarded by {proxy_name} — the real process is in a container or WSL distro"
                    ),
                },
            });
            continue;
        }

        // 2. Hard exclusions: AI agents, LSPs, non-current user, PID 0/1/4, direct children of PID 1,
        //    this app's own PID tree, and cwds inside AI agent state directories.
        if let Some(reason) = check_hard_exclusion(
            sock.pid,
            parent_pid,
            &process_name,
            exe_path.as_deref(),
            &cmdline,
            cwd.as_deref(),
            &excluded_pid_tree,
            current_user.as_ref(),
            proc_user.as_ref(),
        ) {
            report.excluded_count += 1;
            let _ = reason;
            continue;
        }

        // 3. Score dev-server signals.
        let mut score: i32 = 0;
        let mut signals: Vec<String> = Vec::new();

        if project_root.is_some() {
            score += 3;
            signals.push("cwd_in_project(+3)".to_string());
        }
        if matches_dev_cmdline(&cmdline) {
            score += 2;
            signals.push("dev_cmdline(+2)".to_string());
        }
        if age_secs > DEV_UPTIME_THRESHOLD_SECS {
            score += 1;
            signals.push("uptime>30m(+1)".to_string());
        }
        if let Some(ppid) = parent_pid {
            if let Some(parent_proc) = sys_proc.process(Pid::from_u32(ppid)) {
                let pname = parent_proc.name().to_string_lossy().to_ascii_lowercase();
                let stem = pname.strip_suffix(".exe").unwrap_or(&pname);
                let parent_in_proj = parent_proc
                    .cwd()
                    .and_then(|pc| find_matching_project(pc, known_projects))
                    .is_some();
                if SHELL_NAMES.contains(&stem) && parent_in_proj {
                    score += 1;
                    signals.push("parent_shell_in_project(+1)".to_string());
                }
            }
        }
        if is_dev_runtime_name(&process_name) {
            score += 1;
            signals.push("runtime_name(+1)".to_string());
        }

        let is_dev = score >= DEV_SERVER_SCORE_THRESHOLD;
        let disposition = if is_dev {
            ListenerDisposition::DevServer
        } else {
            ListenerDisposition::NonDevListener { score }
        };

        let entry = PortListenerEntry {
            protocol: sock.protocol,
            local_ip: sock.local_ip,
            port: sock.port,
            exposure,
            pid: sock.pid,
            process_name,
            exe_path,
            cmdline,
            cwd,
            project_root,
            start_time,
            age_secs,
            approx_ram_bytes,
            score,
            signals,
            disposition,
        };

        if is_dev {
            report.dev_servers.push(entry);
        } else {
            report.other_listeners.push(entry);
        }
    }

    report.dev_servers.sort_by_key(|e| (e.port, e.pid));
    report.proxy_forwarded.sort_by_key(|e| (e.port, e.pid));
    report.other_listeners.sort_by_key(|e| (e.port, e.pid));
    report
}

/// Evaluate hard-exclusion rules for a candidate listener process.
#[allow(clippy::too_many_arguments)]
pub fn check_hard_exclusion(
    pid: u32,
    parent_pid: Option<u32>,
    process_name: &str,
    exe_path: Option<&Path>,
    cmdline: &str,
    cwd: Option<&Path>,
    excluded_pid_tree: &HashSet<u32>,
    current_user: Option<&sysinfo::Uid>,
    proc_user: Option<&sysinfo::Uid>,
) -> Option<String> {
    if pid == 0 || pid == 1 || (cfg!(target_os = "windows") && pid == 4) {
        return Some("system/init PID".to_string());
    }
    if parent_pid == Some(1) {
        return Some("direct child of PID 1".to_string());
    }
    if excluded_pid_tree.contains(&pid) {
        return Some("ai-cleaner own PID tree".to_string());
    }
    if let (Some(cur), Some(owner)) = (current_user, proc_user) {
        if cur != owner {
            return Some("not owned by current user".to_string());
        }
    }

    if let Some(pat) = matches_hard_excluded_pattern(process_name, exe_path, cmdline) {
        return Some(format!("hard-excluded AI agent / LSP ({pat})"));
    }

    if let Some(dir) = cwd {
        for comp in dir.components() {
            let name = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if AGENT_STATE_DIR_NAMES.iter().any(|s| *s == name) {
                return Some(format!("cwd inside AI agent state directory ({name})"));
            }
        }
    }

    None
}

/// Pure pattern matcher checking exe name, exe path, and cmdline tokens against `HARD_EXCLUDED_PATTERNS`.
pub fn matches_hard_excluded_pattern(
    process_name: &str,
    exe_path: Option<&Path>,
    cmdline: &str,
) -> Option<&'static str> {
    let pname_lower = process_name.to_ascii_lowercase();
    let pname_stem = pname_lower.strip_suffix(".exe").unwrap_or(&pname_lower);
    let exe_lower = exe_path
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let cmd_lower = cmdline.to_ascii_lowercase();

    for &pat in HARD_EXCLUDED_PATTERNS {
        if pname_stem == pat || pname_stem.contains(pat) {
            return Some(pat);
        }
        if exe_lower.contains(pat) {
            return Some(pat);
        }
        if cmd_lower.split_whitespace().any(|tok| {
            let clean = tok.trim_matches(|c| c == '"' || c == '\'');
            let base = Path::new(clean)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(clean);
            base == pat || clean.contains(pat)
        }) {
            return Some(pat);
        }
    }
    None
}

/// Pure TOCTOU check verifying live OS `(start_time, cmdline, exe_path)` still matches the confirmed snapshot.
pub fn verify_toctou_against_live(
    snapshot: &KillTargetSnapshot,
    live_start_time: Option<u64>,
    live_cmdline: Option<&str>,
    live_exe_path: Option<&Path>,
) -> Result<()> {
    let (Some(ls), Some(lc)) = (live_start_time, live_cmdline) else {
        return Err(CleanerError::Config(
            "process changed since confirmation (PID no longer active)".to_string(),
        ));
    };
    if ls != snapshot.start_time || lc != snapshot.cmdline {
        return Err(CleanerError::Config(
            "process changed since confirmation".to_string(),
        ));
    }
    if let Some(ref expected_exe) = snapshot.exe_path {
        if live_exe_path != Some(expected_exe.as_path()) {
            return Err(CleanerError::Config(
                "process changed since confirmation (executable path mismatch)".to_string(),
            ));
        }
    }
    Ok(())
}

/// Capture live `(start_time, cmdline, exe_path)` from the OS for `pid`.
pub fn read_live_process_identity(pid: u32) -> (Option<u64>, Option<String>, Option<PathBuf>) {
    let (os_start, os_image) = sys::query_process_times_and_image(pid);
    let Ok(mut sys_proc) = System::new() else {
        return (None, None, None);
    };
    let spid = Pid::from_u32(pid);
    sys_proc.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[spid]),
        true,
        ProcessRefreshKind::everything().with_cmd(UpdateKind::Always),
    );
    let Some(proc_info) = sys_proc.process(spid) else {
        return (None, None, None);
    };
    let start = os_start.unwrap_or_else(|| proc_info.start_time());
    let cmd = proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let exe = proc_info.exe().map(Path::to_path_buf).or(os_image);
    (Some(start), Some(cmd), exe)
}

/// Prepare a `KillTargetSnapshot` for `port`, refusing hard-excluded processes
/// and proxy forwarders cleanly.
pub fn prepare_kill_target(
    port: u16,
    known_projects: &[PathBuf],
    allow_non_dev: bool,
) -> Result<KillTargetSnapshot> {
    let report = inspect_ports(known_projects);

    if let Some(proxy) = report.proxy_forwarded.iter().find(|e| e.port == port) {
        if let ListenerDisposition::ProxyForwarded { ref message } = proxy.disposition {
            return Err(CleanerError::Config(message.clone()));
        }
    }

    let entry = report
        .dev_servers
        .iter()
        .find(|e| e.port == port)
        .or_else(|| {
            if allow_non_dev {
                report.other_listeners.iter().find(|e| e.port == port)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            CleanerError::Config(format!(
                "no killable dev-server listener found on port {port} (excluded agents/LSPs and proxy forwarders are never offered for kill)"
            ))
        })?;

    Ok(KillTargetSnapshot {
        port: entry.port,
        protocol: entry.protocol,
        pid: entry.pid,
        process_name: entry.process_name.clone(),
        exe_path: entry.exe_path.clone(),
        start_time: entry.start_time,
        cmdline: entry.cmdline.clone(),
        project_root: entry.project_root.clone(),
        age_secs: entry.age_secs,
    })
}

/// Execute TOCTOU-verified termination:
/// 1. Re-verify `start_time` & `cmdline` immediately before signalling (`"process changed since confirmation"` on mismatch).
/// 2. Graceful termination first, wait up to `graceful_wait` (5 s), escalate if still alive.
/// 3. Monitor `rebind_wait` (5 s) for port re-bind (`"supervised process (pm2/nodemon) — stop the supervisor instead"`).
pub fn execute_kill_with_toctou(
    snapshot: &KillTargetSnapshot,
    graceful_wait: Duration,
    rebind_wait: Duration,
) -> Result<KillReport> {
    // Final hard-exclusion check right before signaling.
    if let Some(pat) = matches_hard_excluded_pattern(
        &snapshot.process_name,
        snapshot.exe_path.as_deref(),
        &snapshot.cmdline,
    ) {
        return Err(CleanerError::Config(format!(
            "refusing to kill hard-excluded process matching '{pat}'"
        )));
    }

    // TOCTOU guard: re-read start_time + cmdline + exe_path immediately before signalling.
    let (live_start, live_cmd, live_exe) = read_live_process_identity(snapshot.pid);
    verify_toctou_against_live(
        snapshot,
        live_start,
        live_cmd.as_deref(),
        live_exe.as_deref(),
    )?;

    // Step 1: graceful termination first.
    let _ = sys::terminate_process_graceful(snapshot.pid);
    let deadline = Instant::now() + graceful_wait;
    let mut graceful_succeeded = false;
    while Instant::now() < deadline {
        if !is_pid_running(snapshot.pid) {
            graceful_succeeded = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }

    let mut escalated_force = false;
    if !graceful_succeeded && is_pid_running(snapshot.pid) {
        // Re-check TOCTOU once more before escalating to SIGKILL / TerminateProcess.
        let (ls2, lc2, le2) = read_live_process_identity(snapshot.pid);
        verify_toctou_against_live(snapshot, ls2, lc2.as_deref(), le2.as_deref())?;
        sys::terminate_process_force(snapshot.pid).map_err(|e| {
            CleanerError::Config(format!("failed terminating PID {}: {e}", snapshot.pid))
        })?;
        escalated_force = true;

        let force_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < force_deadline && is_pid_running(snapshot.pid) {
            thread::sleep(Duration::from_millis(100));
        }
    }

    // Step 2: check whether a supervisor (pm2/nodemon) re-binds the port within `rebind_wait`.
    let mut supervised_rebound = false;
    let rebind_deadline = Instant::now() + rebind_wait;
    while Instant::now() < rebind_deadline {
        let listeners = sys::list_listening_sockets();
        if listeners.iter().any(|s| {
            s.protocol == SocketProtocol::Tcp && s.port == snapshot.port && s.pid != snapshot.pid
        }) {
            supervised_rebound = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    let message = if supervised_rebound {
        "supervised process (pm2/nodemon) — stop the supervisor instead".to_string()
    } else if escalated_force {
        format!(
            "terminated PID {} on port {} (escalated after graceful timeout)",
            snapshot.pid, snapshot.port
        )
    } else {
        format!(
            "gracefully stopped PID {} on port {}",
            snapshot.pid, snapshot.port
        )
    };

    Ok(KillReport {
        port: snapshot.port,
        pid: snapshot.pid,
        process_name: snapshot.process_name.clone(),
        project_root: snapshot.project_root.clone(),
        graceful_succeeded,
        escalated_force,
        supervised_rebound,
        message,
    })
}

fn is_pid_running(pid: u32) -> bool {
    let Ok(mut sys_proc) = System::new() else {
        return false;
    };
    let spid = Pid::from_u32(pid);
    sys_proc.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[spid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys_proc.process(spid).is_some()
}

fn detect_proxy_owner(process_name: &str, exe_path: Option<&Path>) -> Option<String> {
    let pname = process_name.to_ascii_lowercase();
    let exe = exe_path
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    for pat in PROXY_OWNER_PATTERNS {
        if pname.contains(pat) || exe.contains(pat) {
            return Some(process_name.to_string());
        }
    }
    None
}

fn find_matching_project(cwd: &Path, known_projects: &[PathBuf]) -> Option<PathBuf> {
    let mut best: Option<&PathBuf> = None;
    for proj in known_projects {
        if cwd_starts_with(cwd, proj)
            && best
                .map(|b| proj.components().count() > b.components().count())
                .unwrap_or(true)
        {
            best = Some(proj);
        }
    }
    if let Some(b) = best {
        return Some(b.clone());
    }
    // Also check if `cwd` or an ancestor contains a real project manifest.
    for anc in cwd.ancestors().take(4) {
        if anc.join("package.json").is_file()
            || anc.join("pyproject.toml").is_file()
            || anc.join("Cargo.toml").is_file()
            || anc.join("go.mod").is_file()
        {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn cwd_starts_with(cwd: &Path, root: &Path) -> bool {
    if cfg!(target_os = "windows") {
        let c = cwd.to_string_lossy().to_ascii_lowercase();
        let r = root.to_string_lossy().to_ascii_lowercase();
        c == r || c.starts_with(&format!("{r}\\")) || c.starts_with(&format!("{r}/"))
    } else {
        cwd.starts_with(root)
    }
}

fn matches_dev_cmdline(cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    DEV_CMDLINE_PATTERNS.iter().any(|p| lower.contains(p))
}

fn is_dev_runtime_name(process_name: &str) -> bool {
    let lower = process_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    RUNTIME_NAMES.contains(&stem)
}

fn collect_self_pid_tree(sys_proc: &System, self_pid: u32) -> HashSet<u32> {
    let mut set = HashSet::new();
    set.insert(self_pid);

    // Ancestors of self_pid.
    let mut cur = self_pid;
    for _ in 0..64 {
        if let Some(p) = sys_proc.process(Pid::from_u32(cur)) {
            if let Some(ppid) = p.parent().map(|pp| pp.as_u32()) {
                if ppid != 0 && set.insert(ppid) {
                    cur = ppid;
                    continue;
                }
            }
        }
        break;
    }

    // Descendants of self_pid.
    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (pid, proc_info) in sys_proc.processes() {
        if let Some(ppid) = proc_info.parent() {
            children_map
                .entry(ppid.as_u32())
                .or_default()
                .push(pid.as_u32());
        }
    }
    let mut stack = vec![self_pid];
    while let Some(p) = stack.pop() {
        if let Some(kids) = children_map.get(&p) {
            for &kid in kids {
                if set.insert(kid) {
                    stack.push(kid);
                }
            }
        }
    }
    set
}
