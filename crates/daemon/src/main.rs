//! Foreground background service + local loopback IPC server for AI-Cleaner.
//!
//! Holds the exclusive single-writer lock on `<data>/ai-cleaner.lock` for its
//! lifetime, owns all SQLite writes, maintains the lock heartbeat, and answers
//! local IPC status/ping/shutdown queries without opening any external socket.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ai_cleaner_core::config::AppPaths;
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::lock::{unix_now_secs, WriterLock};
use ai_cleaner_gui_bridge::{DaemonStatusDto, IpcRequest, IpcResponse};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

/// Interval between lock heartbeat updates (well under the 60s stale window).
const HEARTBEAT_INTERVAL_SECS: u64 = 15;

/// Poll sleep so the IPC accept loop responds promptly to shutdown.
const ACCEPT_POLL_MS: u64 = 100;

#[derive(Debug, Parser)]
#[command(name = "ai-cleaner-daemon", version, about = "AI-Cleaner single-writer daemon and local IPC server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the daemon in the foreground (default).
    Run,
    /// Query a running daemon over local IPC.
    Status,
    /// Ask a running daemon to shut down cleanly.
    Stop,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let paths = AppPaths::resolve().context("failed to resolve OS application paths")?;

    match cli.command.unwrap_or(Commands::Run) {
        Commands::Run => run_daemon(&paths),
        Commands::Status => {
            let resp = send_ipc(&paths, &IpcRequest::Status)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        Commands::Stop => {
            let resp = send_ipc(&paths, &IpcRequest::Shutdown)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
    }
}

fn run_daemon(paths: &AppPaths) -> Result<()> {
    fs::create_dir_all(&paths.data_dir)
        .with_context(|| format!("failed to create data dir {}", paths.data_dir.display()))?;

    let lock = WriterLock::acquire(&paths.lock_file).with_context(|| {
        format!(
            "cannot start daemon: lock unavailable at {}",
            paths.lock_file.display()
        )
    })?;
    let lock = Arc::new(Mutex::new(lock));

    let db = IndexDb::open(&paths.db_file)
        .with_context(|| format!("failed to open index database at {}", paths.db_file.display()))?;
    let db = Arc::new(Mutex::new(db));

    // Bind strictly to loopback (127.0.0.1:0) for local CLI/GUI IPC only.
    // No external network interface is ever bound or contacted (Mandate R4).
    let listener = TcpListener::bind("127.0.0.1:0")
        .context("failed to bind local loopback IPC listener")?;
    let local_addr = listener.local_addr()?.to_string();
    listener
        .set_nonblocking(true)
        .context("failed to set nonblocking mode on IPC listener")?;

    fs::write(&paths.ipc_addr_file, local_addr.as_bytes()).with_context(|| {
        format!(
            "failed to write IPC endpoint file {}",
            paths.ipc_addr_file.display()
        )
    })?;

    info!(
        pid = std::process::id(),
        ipc = %local_addr,
        lock = %paths.lock_file.display(),
        db = %paths.db_file.display(),
        "ai-cleaner daemon started"
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let started_at = unix_now_secs();

    // Heartbeat thread keeps the single-writer lock metadata fresh.
    let hb_shutdown = Arc::clone(&shutdown);
    let hb_lock = Arc::clone(&lock);
    let hb_handle = thread::spawn(move || {
        while !hb_shutdown.load(Ordering::Relaxed) {
            for _ in 0..(HEARTBEAT_INTERVAL_SECS * 10) {
                if hb_shutdown.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
            if let Ok(mut guard) = hb_lock.lock() {
                if let Err(err) = guard.heartbeat() {
                    warn!("failed to refresh lock heartbeat: {err}");
                }
            }
        }
    });

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if let Err(err) = handle_client(
                    stream,
                    &lock,
                    &db,
                    &paths.lock_file,
                    started_at,
                    &shutdown,
                ) {
                    warn!("IPC client error: {err}");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(err) => {
                error!("IPC accept error: {err}");
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }

    shutdown.store(true, Ordering::Relaxed);
    let _ = hb_handle.join();
    let _ = fs::remove_file(&paths.ipc_addr_file);
    info!("ai-cleaner daemon stopped cleanly");
    Ok(())
}

fn handle_client(
    stream: TcpStream,
    lock: &Arc<Mutex<WriterLock>>,
    db: &Arc<Mutex<IndexDb>>,
    lock_path: &std::path::Path,
    started_at: u64,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let read_n = reader.read_line(&mut line)?;
    if read_n == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(IpcRequest::Ping) => IpcResponse::Pong {
            pid: std::process::id(),
        },
        Ok(IpcRequest::Status) => build_status_response(lock, db, lock_path, started_at),
        Ok(IpcRequest::Shutdown) => {
            shutdown.store(true, Ordering::Relaxed);
            IpcResponse::ShuttingDown
        }
        Err(err) => IpcResponse::Error {
            message: format!("invalid IPC request: {err}"),
        },
    };

    let mut writer = stream;
    let mut payload = serde_json::to_vec(&response)?;
    payload.push(b'\n');
    writer.write_all(&payload)?;
    writer.flush()?;
    let _ = writer.shutdown(Shutdown::Both);
    Ok(())
}

fn build_status_response(
    lock: &Arc<Mutex<WriterLock>>,
    db: &Arc<Mutex<IndexDb>>,
    lock_path: &std::path::Path,
    started_at: u64,
) -> IpcResponse {
    let lock_meta = match lock.lock() {
        Ok(g) => g.metadata().clone(),
        Err(e) => {
            return IpcResponse::Error {
                message: format!("lock mutex poisoned: {e}"),
            }
        }
    };
    let db_status = match db.lock() {
        Ok(g) => match g.status() {
            Ok(s) => s,
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("database status failed: {e}"),
                }
            }
        },
        Err(e) => {
            return IpcResponse::Error {
                message: format!("database mutex poisoned: {e}"),
            }
        }
    };

    IpcResponse::Ok {
        daemon: DaemonStatusDto {
            pid: lock_meta.pid,
            hostname: lock_meta.hostname,
            started_at,
            heartbeat_at: lock_meta.heartbeat_at,
            db: db_status,
            lock_path: lock_path.display().to_string(),
        },
    }
}

fn send_ipc(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse> {
    let addr = fs::read_to_string(&paths.ipc_addr_file).with_context(|| {
        format!(
            "daemon does not appear to be running (missing {})",
            paths.ipc_addr_file.display()
        )
    })?;
    let addr = addr.trim();
    let mut stream =
        TcpStream::connect(addr).with_context(|| format!("failed to connect to daemon at {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    let resp: IpcResponse = serde_json::from_str(resp_line.trim())
        .with_context(|| format!("invalid daemon IPC response: {resp_line:?}"))?;
    Ok(resp)
}
