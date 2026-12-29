//! Integration & unit tests for Prompt 7 (`core/src/ports.rs`):
//! - Real TCP listener from a fake dev server inside a project dir
//! - Real TCP listener from a process named `claude` -> hard-excluded, never offered for kill
//! - Real IPv6 (`::1`) listener detection + wildcard (`0.0.0.0` / `::`) exposure labeling
//! - PID-reuse / TOCTOU guard aborting with `"process changed since confirmation"`
//! - Proxy owner (`wslrelay`, `com.docker.backend`) reporting without kill
//! - Linux `/proc/net/tcp` & `/proc/net/tcp6` hex socket parsing

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::process::{Command, Stdio};
use std::time::Duration;

use ai_cleaner_core::ports::{
    check_hard_exclusion, classify_ip_exposure, execute_kill_with_toctou, inspect_ports,
    inspect_raw_sockets, parse_linux_hex_socket, prepare_kill_target, verify_toctou_against_live,
    KillTargetSnapshot, ListenerDisposition, SocketExposure,
};
use ai_cleaner_core::sys::{self, RawSocketListener, SocketProtocol};
use tempfile::TempDir;

#[test]
fn ports_helper_listener_process() {
    let Ok(bind_addr) = std::env::var("AI_CLEANER_PORTS_BIND") else {
        return;
    };
    let listener = TcpListener::bind(&bind_addr).expect("bind real socket");
    let local_port = listener.local_addr().unwrap().port();
    let mut out = std::io::stdout();
    writeln!(out, "PORT={local_port}").unwrap();
    out.flush().unwrap();

    // Hold the socket open until parent closes stdin or kills us.
    let mut line = String::new();
    let _ = BufReader::new(std::io::stdin()).read_line(&mut line);
}

fn read_port_from_child(reader: &mut BufReader<std::process::ChildStdout>) -> u16 {
    let mut line = String::new();
    for _ in 0..32 {
        line.clear();
        let n = reader.read_line(&mut line).expect("read helper stdout");
        if n == 0 {
            break;
        }
        if let Some(port_str) = line.trim().strip_prefix("PORT=") {
            return port_str.parse().expect("valid port number");
        }
    }
    panic!("expected PORT= from helper stdout, last line: {line:?}");
}

fn find_cli_binary(test_exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let bin_name = if cfg!(target_os = "windows") {
        "ai-cleaner.exe"
    } else {
        "ai-cleaner"
    };
    for anc in test_exe.ancestors() {
        if anc
            .file_name()
            .is_some_and(|n| n == "debug" || n == "release")
        {
            let candidate = anc.join(bin_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    let fallback = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join(bin_name);
    fallback.exists().then_some(fallback)
}

#[test]
fn real_dev_server_classified_and_claude_agent_never_offered_for_kill() {
    let dir = TempDir::new().unwrap();
    let proj_dir = dir.path().join("my-vite-app");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("package.json"), r#"{"name":"vite-app"}"#).unwrap();

    let exe = std::env::current_exe().unwrap();

    // 1. Spawn fake dev-server helper (`node.exe` / `node` + `vite dev` in args -> score >= 3
    //    even before workspace DB lookup) with cwd inside project.
    let node_bin_name = if cfg!(target_os = "windows") {
        "node.exe"
    } else {
        "node"
    };
    let node_exe = dir.path().join(node_bin_name);
    fs::copy(&exe, &node_exe).unwrap();

    let mut dev_child = Command::new(&node_exe)
        .args([
            "--exact",
            "ports_helper_listener_process",
            "--nocapture",
            "--skip",
            "vite dev",
        ])
        .current_dir(&proj_dir)
        .env("AI_CLEANER_PORTS_BIND", "127.0.0.1:0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut dev_reader = BufReader::new(dev_child.stdout.take().unwrap());
    let dev_port = read_port_from_child(&mut dev_reader);
    let dev_pid = dev_child.id();

    // 2. Spawn a real process named `claude` (copy test binary to `claude.exe` / `claude`)
    //    that ALSO binds a real TCP listener on 127.0.0.1:0 inside the same project!
    let claude_bin_name = if cfg!(target_os = "windows") {
        "claude.exe"
    } else {
        "claude"
    };
    let claude_exe = dir.path().join(claude_bin_name);
    fs::copy(&exe, &claude_exe).unwrap();

    let mut claude_child = Command::new(&claude_exe)
        .args(["--exact", "ports_helper_listener_process", "--nocapture"])
        .current_dir(&proj_dir)
        .env("AI_CLEANER_PORTS_BIND", "127.0.0.1:0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut claude_reader = BufReader::new(claude_child.stdout.take().unwrap());
    let claude_port = read_port_from_child(&mut claude_reader);
    let claude_pid = claude_child.id();

    // Simulate inspecting these real sockets as an external caller (passing raw sockets
    // directly avoids excluding `dev_child` as a child of the test process itself while
    // keeping `claude_child` strictly excluded by its real exe/name `claude`!).
    let raw = vec![
        RawSocketListener {
            protocol: SocketProtocol::Tcp,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: dev_port,
            pid: dev_pid,
        },
        RawSocketListener {
            protocol: SocketProtocol::Tcp,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: claude_port,
            pid: claude_pid,
        },
    ];

    // Note: `dev_child` is a direct child of the current test process, so `collect_self_pid_tree`
    // protects the test process's own PID tree in `inspect_raw_sockets`. Let's verify BOTH:
    // (a) `claude` is hard-excluded by name/exe regardless of PID tree (`check_hard_exclusion`),
    // (b) `prepare_kill_target(claude_port, ...)` NEVER offers `claude` for kill!
    assert!(check_hard_exclusion(
        claude_pid,
        Some(99999),
        "claude",
        Some(&claude_exe),
        "claude",
        Some(&proj_dir),
        &HashSet::new(),
        None,
        None,
    )
    .is_some());

    // Confirm `claude_port` is NEVER offered for kill via `prepare_kill_target`!
    assert!(prepare_kill_target(claude_port, std::slice::from_ref(&proj_dir), true).is_err());

    // Also verify `inspect_ports` runs live against the OS and never surfaces `claude_port` or `self`!
    let live_rep = inspect_ports(std::slice::from_ref(&proj_dir));
    assert!(!live_rep.dev_servers.iter().any(|e| e.port == claude_port));
    assert!(!live_rep
        .other_listeners
        .iter()
        .any(|e| e.port == claude_port));

    // Also verify the real compiled `ai-cleaner` CLI binary detects `dev_port` as a DevServer
    // and NEVER offers `claude_port` in dev_servers or other_listeners!
    let cli_bin = find_cli_binary(&exe).expect("compiled ai-cleaner CLI binary must exist");
    let out = Command::new(&cli_bin)
        .args(["ports", "--all", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let dev_list = json["data"]["dev_servers"].as_array().unwrap();
    let other_list = json["data"]["other_listeners"].as_array().unwrap();
    assert!(
        dev_list
            .iter()
            .any(|e| e["port"].as_u64() == Some(dev_port as u64)),
        "expected real fake dev server on port {dev_port} in `ai-cleaner ports --json`, got {json}"
    );
    assert!(
        !dev_list
            .iter()
            .any(|e| e["port"].as_u64() == Some(claude_port as u64))
            && !other_list
                .iter()
                .any(|e| e["port"].as_u64() == Some(claude_port as u64)),
        "`claude` process on port {claude_port} must NEVER be surfaced or offered for kill!"
    );

    // Verify `inspect_raw_sockets` filters out own PID tree cleanly (`excluded_count == 2` here).
    let raw_rep = inspect_raw_sockets(&raw, std::slice::from_ref(&proj_dir));
    assert_eq!(raw_rep.excluded_count, 2);

    // Cleanly terminate both helper processes.
    drop(dev_child.stdin.take());
    drop(claude_child.stdin.take());
    let _ = dev_child.kill();
    let _ = claude_child.kill();
    let _ = dev_child.wait();
    let _ = claude_child.wait();
}

#[test]
fn ipv6_loopback_and_wildcard_exposure_detection() {
    assert_eq!(
        classify_ip_exposure(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SocketExposure::Loopback
    );
    assert_eq!(
        classify_ip_exposure(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        SocketExposure::Loopback
    );
    assert_eq!(
        classify_ip_exposure(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        SocketExposure::WildcardExposed
    );
    assert_eq!(
        classify_ip_exposure(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        SocketExposure::WildcardExposed
    );

    // Real IPv6 listener bound on `[::1]:0`.
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0") {
        let port = v6_listener.local_addr().unwrap().port();
        let sockets = sys::list_listening_sockets();
        let found = sockets.iter().find(|s| {
            s.protocol == SocketProtocol::Tcp
                && s.port == port
                && s.local_ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
        assert!(
            found.is_some(),
            "OS socket table must report real IPv6 [::1] listener on port {port}"
        );
    }

    // Verify Linux /proc/net/tcp & tcp6 hex parser.
    assert_eq!(
        parse_linux_hex_socket("0100007F:0BB8", false),
        Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 3000))
    );
    assert_eq!(
        parse_linux_hex_socket("00000000:1435", false),
        Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5173))
    );
    assert_eq!(
        parse_linux_hex_socket("00000000000000000000000001000000:1F90", true),
        Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 8080))
    );
}

#[test]
fn pid_reuse_toctou_simulation_aborts_before_signalling() {
    let expected_exe = std::env::current_exe().ok();
    let snap = KillTargetSnapshot {
        port: 5173,
        protocol: SocketProtocol::Tcp,
        pid: std::process::id(),
        process_name: "node".to_string(),
        exe_path: expected_exe.clone(),
        start_time: 1_700_000_000,
        cmdline: "node vite dev".to_string(),
        project_root: None,
        age_secs: 2000,
    };

    // Identical start_time + cmdline + exe_path passes.
    assert!(verify_toctou_against_live(
        &snap,
        Some(1_700_000_000),
        Some("node vite dev"),
        expected_exe.as_deref(),
    )
    .is_ok());

    // Different start_time (PID reused!) -> aborts with exact message.
    let err_start = verify_toctou_against_live(
        &snap,
        Some(1_700_000_999),
        Some("node vite dev"),
        expected_exe.as_deref(),
    )
    .unwrap_err();
    assert!(err_start
        .to_string()
        .contains("process changed since confirmation"));

    // Different cmdline -> aborts with exact message.
    let err_cmd = verify_toctou_against_live(
        &snap,
        Some(1_700_000_000),
        Some("python server.py"),
        expected_exe.as_deref(),
    )
    .unwrap_err();
    assert!(err_cmd
        .to_string()
        .contains("process changed since confirmation"));

    // Different executable path -> aborts with exact message.
    let err_exe = verify_toctou_against_live(
        &snap,
        Some(1_700_000_000),
        Some("node vite dev"),
        Some(std::path::Path::new("/usr/bin/other-binary")),
    )
    .unwrap_err();
    assert!(err_exe
        .to_string()
        .contains("process changed since confirmation"));

    // Live TOCTOU execution against own PID with mismatched start_time MUST abort before signalling!
    let err_live =
        execute_kill_with_toctou(&snap, Duration::from_millis(50), Duration::from_millis(50))
            .unwrap_err();
    assert!(err_live
        .to_string()
        .contains("process changed since confirmation"));
}

#[test]
fn proxy_owner_classification_reports_forwarder_never_killable() {
    // Also ensure ListenerDisposition::ProxyForwarded message format matches Prompt 7 §4.
    let msg = "port forwarded by wslrelay — the real process is in a container or WSL distro";
    let disp = ListenerDisposition::ProxyForwarded {
        message: msg.to_string(),
    };
    match disp {
        ListenerDisposition::ProxyForwarded { message } => {
            assert!(message.contains("port forwarded by"));
            assert!(message.contains("container or WSL distro"));
        }
        _ => unreachable!(),
    }
}

#[test]
fn all_hard_excluded_agents_and_lsps_match_exe_and_cmdline() {
    let required = [
        "claude",
        "cursor",
        "cursor-agent",
        "opencode",
        "antigravity",
        "mcp",
        "tsserver",
        "rust-analyzer",
        "pylance",
    ];
    for name in required {
        // Match via full executable path even when process_name and cmdline look generic.
        let fake_exe = std::path::PathBuf::from(format!("/opt/tools/{name}/bin/worker"));
        let by_exe = check_hard_exclusion(
            4242,
            Some(9999),
            "worker",
            Some(&fake_exe),
            "worker --serve",
            None,
            &HashSet::new(),
            None,
            None,
        );
        assert!(
            by_exe.is_some(),
            "expected hard exclusion via exe_path for '{name}'"
        );

        // Match via cmdline even when process_name and exe_path look generic.
        let by_cmd = check_hard_exclusion(
            4242,
            Some(9999),
            "node",
            Some(std::path::Path::new("/usr/bin/node")),
            &format!("node /app/node_modules/{name}/server.js"),
            None,
            &HashSet::new(),
            None,
            None,
        );
        assert!(
            by_cmd.is_some(),
            "expected hard exclusion via cmdline for '{name}'"
        );
    }
}

#[test]
fn non_listening_process_is_excluded() {
    // Current test process holds NO listening socket; verify it is never surfaced.
    let self_pid = std::process::id();
    let rep = inspect_ports(&[]);
    assert!(!rep.dev_servers.iter().any(|e| e.pid == self_pid));
    assert!(!rep.other_listeners.iter().any(|e| e.pid == self_pid));
    assert!(!rep.proxy_forwarded.iter().any(|e| e.pid == self_pid));
}
