mod api;
mod replay;
mod state;
mod uds_client;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};

#[cfg(unix)]
use crate::api::build_pc_collab_router;
use crate::api::{build_dev_router, build_router};
use crate::state::AppState;

const DEFAULT_DATA_DIR: &str = "/data/adb/fricap";
const DEFAULT_ASSETS_DIR: &str = "/data/adb/modules/fricap/share/fritap";
const DEFAULT_EXPORT_DIR: &str = "/sdcard/Download/friCap";
const DEFAULT_SOCK_PATH: &str = "/data/adb/fricap/run/fricapd.sock";

#[derive(Parser)]
#[command(name = "fricap", version, about = "friCap: Rust/KernelSU mobile TLS capture & analysis engine powered by friTap")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run background daemon listening on root-only 0600 Unix Domain Socket.
    Daemon {
        #[arg(long, default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long, default_value = DEFAULT_ASSETS_DIR)]
        assets_dir: PathBuf,
        #[arg(long, default_value = DEFAULT_EXPORT_DIR)]
        export_dir: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCK_PATH)]
        socket: String,
    },
    /// Run CLI / KernelSU WebUI bridge client over Unix Domain Socket.
    Ctl {
        #[arg(long, default_value = DEFAULT_SOCK_PATH)]
        socket: String,
        #[command(subcommand)]
        action: CtlAction,
    },
    /// Run local HTTP + WebSocket preview server for PC development & offline .tap replay.
    DevServer {
        #[arg(long, default_value = "127.0.0.1:8899")]
        listen: String,
        #[arg(long, default_value = ".cache/dev-data")]
        data_dir: PathBuf,
        #[arg(long, default_value = "assets/fritap")]
        assets_dir: PathBuf,
        #[arg(long, default_value = ".cache/dev-exports")]
        export_dir: PathBuf,
        #[arg(long, default_value = "module/webroot")]
        webroot: PathBuf,
    },
    /// Print local environment diagnostics.
    Doctor {
        #[arg(long, default_value = DEFAULT_ASSETS_DIR)]
        assets_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum CtlAction {
    /// Send a single HTTP-over-UDS request and print response body to stdout.
    Call {
        method: String,
        path: String,
        body: Option<String>,
    },
    /// Subscribe to real-time JSONL capture events over UDS.
    Stream,
    /// Print daemon health status JSON.
    Status,
    /// Gracefully stop the active capture session.
    Stop,
    /// Record a timestamped phase marker in the active capture.
    Phase { label: String },
}

fn detect_multicall_default() -> Option<String> {
    let exe = std::env::args().next()?;
    let base = exe.rsplit(['/', '\\']).next().unwrap_or(&exe);
    if base == "fricapd" {
        Some("daemon".to_string())
    } else if base == "fricapctl" {
        Some("ctl".to_string())
    } else {
        None
    }
}

fn make_backend() -> Option<Arc<dyn fricap_frida::CaptureBackend>> {
    #[cfg(all(feature = "frida-devkit", target_os = "android"))]
    {
        return Some(Arc::new(fricap_frida::real_backend::RealFridaBackend::new()));
    }
    #[cfg(not(all(feature = "frida-devkit", target_os = "android")))]
    {
        None
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    // Support BusyBox/ksud-style multi-call invocation via symlink name (`fricapd` / `fricapctl`).
    let mut args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || (args.len() >= 2 && args[1].starts_with('-')) {
        if let Some(sub) = detect_multicall_default() {
            args.insert(1, sub);
        }
    } else if let Some(sub) = detect_multicall_default() {
        let known = ["daemon", "ctl", "dev-server", "doctor", "help", "--help", "-h", "--version", "-V"];
        if !known.contains(&args[1].as_str()) {
            args.insert(1, sub);
        }
    }

    let cli = Cli::parse_from(args);
    match cli.command {
        Some(Commands::Daemon {
            data_dir,
            assets_dir,
            export_dir,
            socket,
        }) => run_daemon(data_dir, assets_dir, export_dir, socket).await,
        Some(Commands::Ctl { socket, action }) => run_ctl(socket, action).await,
        Some(Commands::DevServer {
            listen,
            data_dir,
            assets_dir,
            export_dir,
            webroot,
        }) => run_dev_server(listen, data_dir, assets_dir, export_dir, webroot).await,
        Some(Commands::Doctor { assets_dir }) => run_doctor(assets_dir),
        None => {
            println!(
                "friCap {} — use `daemon`, `ctl`, `dev-server`, or `doctor` (see --help).",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
    }
}

#[allow(unused_variables)]
async fn run_daemon(
    data_dir: PathBuf,
    assets_dir: PathBuf,
    export_dir: PathBuf,
    sock_path: String,
) -> Result<()> {
    let backend = make_backend();
    let state = AppState::new(data_dir.clone(), assets_dir, export_dir, false, backend)?;
    let router = build_router(state.clone());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixListener;

        let sock = PathBuf::from(&sock_path);
        if let Some(parent) = sock.parent() {
            std::fs::create_dir_all(parent)?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        // Root-only 0600 permissions so untrusted apps cannot probe or connect.
        let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::write(data_dir.join("run/fricapd.pid"), std::process::id().to_string());

        info!(socket = %sock_path, "fricapd listening on root-only UDS (zero TCP ports)");

        // Optional PC collaboration TCP listener (only when explicitly enabled in settings).
        // Always enforces Bearer token auth via `build_pc_collab_router` — never shares unauthenticated UDS router.
        let settings = state.settings.read().clone();
        if settings.pc_collab_enabled && settings.pc_collab_token.len() >= 16 {
            let addr = format!("127.0.0.1:{}", settings.pc_collab_port);
            let auth_router = build_pc_collab_router(state.clone(), settings.pc_collab_token.clone());
            tokio::spawn(async move {
                match tokio::net::TcpListener::bind(&addr).await {
                    Ok(tcp) => {
                        info!(addr = %addr, "fricapd PC collab loopback listener active (Bearer token required)");
                        let _ = axum::serve(tcp, auth_router).await;
                    }
                    Err(e) => warn!(error = %e, "failed to bind PC collab loopback"),
                }
            });
        } else if settings.pc_collab_enabled {
            warn!("PC collab enabled but token is shorter than 16 chars; refusing to open loopback TCP port");
        }

        let shutdown_state = state.clone();
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let mut sigterm = tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::terminate(),
                )
                .ok();
                let mut sigint = tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::interrupt(),
                )
                .ok();
                tokio::select! {
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        info!("fricapd received SIGTERM; finalizing active capture before exit");
                    }
                    _ = async {
                        if let Some(ref mut s) = sigint {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        info!("fricapd received SIGINT; finalizing active capture before exit");
                    }
                }
                if shutdown_state.active.read().is_some() {
                    let st = shutdown_state.clone();
                    let _ = tokio::task::spawn_blocking(move || st.stop_capture()).await;
                }
            })
            .await?;
        let _ = std::fs::remove_file(&sock);
        Ok(())
    }

    #[cfg(not(unix))]
    {
        warn!("UDS daemon is for Android/Unix; falling back to loopback dev-server mode.");
        run_dev_server(
            "127.0.0.1:8899".into(),
            data_dir,
            PathBuf::from("assets/fritap"),
            PathBuf::from(".cache/dev-exports"),
            PathBuf::from("module/webroot"),
        )
        .await
    }
}

async fn run_ctl(sock: String, action: CtlAction) -> Result<()> {
    match action {
        CtlAction::Call { method, path, body } => {
            let resolved_body = match body.as_deref() {
                Some("-") => {
                    use std::io::Read;
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    Some(buf)
                }
                _ => body,
            };
            let (_status, text) = uds_client::uds_request(
                &sock,
                &method.to_ascii_uppercase(),
                &path,
                resolved_body.as_deref(),
            )
            .await?;
            println!("{text}");
        }
        CtlAction::Stream => {
            uds_client::uds_stream_lines(&sock, "/api/stream").await?;
        }
        CtlAction::Status => {
            let (_status, text) = uds_client::uds_request(&sock, "GET", "/api/health", None).await?;
            println!("{text}");
        }
        CtlAction::Stop => {
            let (_status, text) =
                uds_client::uds_request(&sock, "POST", "/api/capture/stop", Some("{}")).await?;
            println!("{text}");
        }
        CtlAction::Phase { label } => {
            let body = serde_json::json!({"label": label}).to_string();
            let (_status, text) =
                uds_client::uds_request(&sock, "POST", "/api/capture/phase", Some(&body)).await?;
            println!("{text}");
        }
    }
    Ok(())
}

async fn run_dev_server(
    listen: String,
    data_dir: PathBuf,
    assets_dir: PathBuf,
    export_dir: PathBuf,
    webroot: PathBuf,
) -> Result<()> {
    let state = AppState::new(data_dir, assets_dir, export_dir, true, None)?;
    state.seed_demo_session_if_empty();

    let mut router = build_dev_router(state);
    if webroot.join("index.html").exists() {
        let index = webroot.join("index.html");
        router = router.fallback_service(ServeDir::new(&webroot).not_found_service(ServeFile::new(index)));
    }

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    info!(url = %format!("http://{listen}"), "friCap dev-server started (mock/offline preview mode)");
    axum::serve(listener, router).await?;
    Ok(())
}

fn run_doctor(assets_dir: PathBuf) -> Result<()> {
    let agent = assets_dir.join("fritap_agent.js").exists();
    let memscan = assets_dir.join("fritap_memscan.js").exists();
    let patterns = assets_dir.join("default_patterns.json").exists();
    let sigs = assets_dir.join("sdk_signatures.json").exists();
    let trackers = assets_dir.join("trackers.json").exists();
    let tcpdump = assets_dir.join("tcpdump_arm64_android").exists()
        || assets_dir
            .parent()
            .and_then(|p| p.parent())
            .map(|m| m.join("bin/tcpdump").exists())
            .unwrap_or(false);
    let has_ecapture = fricap_frida::detect_ecapture_binary(std::path::Path::new(DEFAULT_DATA_DIR)).is_some();
    let has_ebpf_uprobe = fricap_frida::detect_ebpf_uprobe_support();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "assets_dir": assets_dir.to_string_lossy(),
            "fritap_agent_js": agent,
            "fritap_memscan_js": memscan,
            "default_patterns_json": patterns,
            "sdk_signatures_json": sigs,
            "trackers_json": trackers,
            "tcpdump_arm64_android": tcpdump,
            "ecapture_binary": has_ecapture,
            "ebpf_uprobe_supported": has_ebpf_uprobe,
            "frida_devkit_linked": cfg!(all(feature = "frida-devkit", target_os = "android")),
        }))?
    );
    Ok(())
}
