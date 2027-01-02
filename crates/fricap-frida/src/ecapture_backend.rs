//! Zero-injection kernel eBPF uprobe capture backend powered by `gojue/ecapture`.
//!
//! Captures TLS plaintext and NSS keylogs directly from Android BoringSSL/OpenSSL
//! without `ptrace`, without injecting `frida-agent`, and without installing CA
//! certificates — bypassing anti-Frida / anti-debug packers (e.g. ijiami `libexec.so`).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::backend::{AgentEventWrapper, CaptureBackend, CaptureHandle, SessionRuntimeEvent};
use crate::config::{CaptureSessionOptions, DeviceMode};
use crate::elf_scanner::discover_package_tls_libraries;
use crate::events::{AddrField, AgentEvent, DatalogEvent};
use crate::uprobe_tls::UprobeTlsSidecar;

/// Locate the `ecapture` binary on Android/Linux.
pub fn detect_ecapture_binary(data_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("/data/adb/modules/fricap/bin/ecapture"),
        data_dir.join("bin/ecapture"),
        PathBuf::from("/data/adb/fricap/bin/ecapture"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

/// Check whether the host kernel exposes `uprobe_events` for eBPF uprobe capture.
pub fn detect_ebpf_uprobe_support() -> bool {
    Path::new("/sys/kernel/tracing/uprobe_events").exists()
        || Path::new("/sys/kernel/debug/tracing/uprobe_events").exists()
}

fn parse_uid_list(raw: &str) -> Option<u32> {
    let uids: Vec<u32> = raw
        .split([',', ' ', '\t'])
        .filter_map(|tok| tok.trim().parse::<u32>().ok())
        .collect();
    // Prefer primary user (user 0, uid < 100_000) when dual-app / clone profiles exist (e.g. `10405,99910405`).
    uids.iter()
        .copied()
        .find(|&u| u < 100_000)
        .or_else(|| uids.first().copied())
}

fn resolve_package_uid(package: &str) -> Result<u32> {
    if let Ok(out) = Command::new("pm")
        .args(["list", "packages", "-U", package])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let prefix = format!("package:{package} uid:");
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix(&prefix) {
                if let Some(uid) = parse_uid_list(rest) {
                    return Ok(uid);
                }
            }
        }
    }
    // Fallback: /data/system/packages.list (`<pkg> <uid> ...`)
    if let Ok(content) = fs::read_to_string("/data/system/packages.list") {
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some(package) {
                if let Some(uid) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                    return Ok(uid);
                }
            }
        }
    }
    Err(anyhow!("未能解析应用 {package} 的 UID（请确认已安装）"))
}

fn detect_default_interface() -> Option<String> {
    for target in ["1.1.1.1", "8.8.8.8", "223.5.5.5"] {
        if let Ok(out) = Command::new("ip").args(["route", "get", target]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let tokens: Vec<&str> = text.split_whitespace().collect();
                for pair in tokens.windows(2) {
                    if pair[0] == "dev" && !pair[1].is_empty() {
                        return Some(pair[1].to_string());
                    }
                }
            }
        }
    }
    // Fallback to common Android wireless interface if present
    if Path::new("/sys/class/net/wlan0").exists() {
        return Some("wlan0".to_string());
    }
    None
}

fn detect_default_libssl() -> PathBuf {
    let candidates = [
        PathBuf::from("/apex/com.android.conscrypt/lib64/libssl.so"),
        PathBuf::from("/system/lib64/libssl.so"),
    ];
    candidates
        .into_iter()
        .find(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("/apex/com.android.conscrypt/lib64/libssl.so"))
}

fn validate_safe_iface(iface: &str) -> Result<()> {
    if iface.is_empty() || iface.len() > 32 || iface.starts_with('-') {
        return Err(anyhow!("无效的网络接口名称: {iface}"));
    }
    if !iface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(anyhow!("网络接口名称包含非法字符: {iface}"));
    }
    Ok(())
}

fn validate_safe_libssl_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || !trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(anyhow!("无效的 libssl.so 路径（必须是绝对路径且不可包含 .. 或控制字符）: {raw}"));
    }
    let path = PathBuf::from(trimmed);
    if cfg!(target_os = "android") && !path.is_file() {
        return Err(anyhow!("指定的 libssl.so 不存在或不是常规文件: {trimmed}"));
    }
    Ok(path)
}

fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn cold_launch_package_without_ptrace(package: &str, user_id: u32) {
    let user_str = user_id.to_string();
    let _ = Command::new("am")
        .args(["force-stop", "--user", &user_str, package])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    thread::sleep(Duration::from_millis(250));

    // Resolve launcher activity for the exact Android user (works for both user 0 and clone user 999)
    let mut launched = false;
    if let Ok(out) = Command::new("cmd")
        .args([
            "package",
            "resolve-activity",
            "--brief",
            "--user",
            &user_str,
            package,
        ])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(component) = stdout
            .lines()
            .last()
            .map(str::trim)
            .filter(|s| s.contains('/'))
        {
            if let Ok(st) = Command::new("am")
                .args(["start", "--user", &user_str, "-n", component])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                launched = st.success();
            }
        }
    }

    // Fallback to `monkey` only for primary user 0 (`monkey` does not support `--user`).
    if !launched && user_id == 0 {
        let _ = Command::new("monkey")
            .args([
                "-p",
                package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub struct EcaptureBackend {
    data_dir: PathBuf,
}

impl EcaptureBackend {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }
}

struct QuicFallbackGuard {
    uid: u32,
}

impl QuicFallbackGuard {
    fn install(uid: u32) -> Self {
        let uid_str = uid.to_string();
        for bin in ["/system/bin/iptables", "/system/bin/ip6tables"] {
            if !Path::new(bin).exists() {
                continue;
            }
            // Remove any stale duplicate first, then insert scoped per-UID UDP 443 REJECT
            let _ = Command::new(bin)
                .args([
                    "-D", "OUTPUT", "-m", "owner", "--uid-owner", &uid_str, "-p", "udp",
                    "--dport", "443", "-m", "comment", "--comment", "fcap_q", "-j", "REJECT",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new(bin)
                .args([
                    "-I", "OUTPUT", "-m", "owner", "--uid-owner", &uid_str, "-p", "udp",
                    "--dport", "443", "-m", "comment", "--comment", "fcap_q", "-j", "REJECT",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        info!(uid, "enabled temporary per-UID QUIC->TCP fallback (UDP 443 REJECT)");
        Self { uid }
    }

    fn remove(self) {
        let uid_str = self.uid.to_string();
        for bin in ["/system/bin/iptables", "/system/bin/ip6tables"] {
            if !Path::new(bin).exists() {
                continue;
            }
            let _ = Command::new(bin)
                .args([
                    "-D", "OUTPUT", "-m", "owner", "--uid-owner", &uid_str, "-p", "udp",
                    "--dport", "443", "-m", "comment", "--comment", "fcap_q", "-j", "REJECT",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        info!(uid = self.uid, "removed temporary per-UID QUIC->TCP fallback rule");
    }
}

/// Cleans up any leftover `fcap_q` UDP 443 iptables rule on daemon startup after an abrupt power loss.
pub fn cleanup_stale_quic_fallback_rules() {
    for bin in ["/system/bin/iptables", "/system/bin/ip6tables"] {
        if !Path::new(bin).exists() {
            continue;
        }
        if let Ok(out) = Command::new(bin).args(["-S", "OUTPUT"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains("fcap_q") && line.starts_with("-A OUTPUT ") {
                    let args: Vec<&str> = line
                        .strip_prefix("-A ")
                        .unwrap_or("")
                        .split_whitespace()
                        .map(|s| s.trim_matches('"'))
                        .collect();
                    if !args.is_empty() {
                        let mut del = vec!["-D"];
                        del.extend(args);
                        let _ = Command::new(bin)
                            .args(&del)
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                }
            }
        }
    }
}

struct EcaptureShared {
    stop_requested: AtomicBool,
    child: Mutex<Option<Child>>,
    extra_children: Mutex<Vec<Child>>,
    attached_pids: Mutex<Vec<u32>>,
}

pub struct EcaptureHandle {
    shared: Arc<EcaptureShared>,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
    extra_threads: Mutex<Vec<thread::JoinHandle<()>>>,
    uprobe_sidecar: Mutex<Option<UprobeTlsSidecar>>,
    quic_guard: Mutex<Option<QuicFallbackGuard>>,
}

fn terminate_ecapture_child(mut child: Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as i32, libc::SIGINT);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                info!(?status, "ecapture exited cleanly after SIGINT");
                break;
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(60));
            }
            _ => {
                warn!("ecapture did not exit within 5s after SIGINT; forcing SIGKILL");
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
}

impl CaptureHandle for EcaptureHandle {
    fn stop(&self) -> Result<()> {
        self.shared.stop_requested.store(true, Ordering::SeqCst);
        if let Some(qg) = self.quic_guard.lock().take() {
            qg.remove();
        }
        if let Some(sidecar) = self.uprobe_sidecar.lock().take() {
            sidecar.stop();
        }
        if let Some(child) = self.shared.child.lock().take() {
            terminate_ecapture_child(child);
        }
        let extras: Vec<Child> = std::mem::take(&mut *self.shared.extra_children.lock());
        for c in extras {
            terminate_ecapture_child(c);
        }
        if let Some(handle) = self.thread.lock().take() {
            let _ = handle.join();
        }
        let extra_handles: Vec<thread::JoinHandle<()>> =
            std::mem::take(&mut *self.extra_threads.lock());
        for h in extra_handles {
            let _ = h.join();
        }
        Ok(())
    }

    fn attached_pids(&self) -> Vec<u32> {
        self.shared.attached_pids.lock().clone()
    }
}

impl CaptureBackend for EcaptureBackend {
    fn name(&self) -> &'static str {
        "ecapture-ebpf"
    }

    fn start(
        &self,
        options: CaptureSessionOptions,
        _agent_js: String,
        _memscan_js: Option<String>,
        _custom_scripts_js: Vec<(String, String)>,
        tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) -> Result<Box<dyn CaptureHandle>> {
        let bin = detect_ecapture_binary(&self.data_dir).ok_or_else(|| {
            anyhow!("未找到 ecapture 二进制（请检查 /data/adb/modules/fricap/bin/ecapture 或 /data/adb/fricap/bin/ecapture）")
        })?;
        if !detect_ebpf_uprobe_support() {
            return Err(anyhow!(
                "当前内核未暴露 uprobe_events，不支持 eBPF uprobe 抓包（请切回 Frida Local/Remote 模式）"
            ));
        }

        let uid = match options.target_uid {
            Some(u) if u > 0 => u,
            _ => resolve_package_uid(&options.target_package)?,
        };
        let user_id = uid / 100_000;

        let (cfg_iface, cfg_source, cfg_libssl) = match &options.device_mode {
            DeviceMode::Ebpf {
                interface,
                text_source,
                libssl,
            } => (
                interface.clone().filter(|s| !s.trim().is_empty()),
                text_source.clone().filter(|s| !s.trim().is_empty()),
                libssl.clone().filter(|s| !s.trim().is_empty()),
            ),
            _ => (None, None, None),
        };

        let libssl_path = match cfg_libssl {
            Some(ref p) => validate_safe_libssl_path(p)?,
            None => detect_default_libssl(),
        };

        let requested_source = cfg_source
            .as_deref()
            .unwrap_or("pcapng")
            .to_ascii_lowercase();
        let (text_source, resolved_iface) = if requested_source == "hook" {
            ("hook".to_string(), None)
        } else {
            let iface = match cfg_iface {
                Some(i) => {
                    let t = i.trim().to_string();
                    validate_safe_iface(&t)?;
                    Some(t)
                }
                None => detect_default_interface(),
            };
            if let Some(i) = iface {
                ("pcapng".to_string(), Some(i))
            } else {
                ("hook".to_string(), None)
            }
        };

        let run_dir = self.data_dir.join("run");
        fs::create_dir_all(&run_dir)?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let jsonl_path = run_dir.join(format!("ecap_{stamp}.jsonl"));
        let keylog_path = run_dir.join(format!("ecap_{stamp}.keys"));
        let _ = fs::remove_file(&jsonl_path);
        let _ = fs::remove_file(&keylog_path);
        // Pre-create regular 0600 files so the reader thread can open immediately and tail without FIFO open deadlock.
        File::create(&jsonl_path)?;
        File::create(&keylog_path)?;
        set_private_file_perms(&jsonl_path);
        set_private_file_perms(&keylog_path);

        let mut cmd = Command::new(&bin);
        cmd.arg("tls")
            .arg("-m")
            .arg("text")
            .arg("--text-source")
            .arg(&text_source)
            .arg("-u")
            .arg(uid.to_string())
            .arg("--libssl")
            .arg(&libssl_path)
            .arg("--output")
            .arg(&jsonl_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if text_source == "pcapng" {
            cmd.arg("--text-raw")
                .arg("-k")
                .arg(&keylog_path);
            if let Some(ref iface) = resolved_iface {
                cmd.arg("-i").arg(iface);
            }
        }

        info!(
            bin = %bin.display(),
            pkg = %options.target_package,
            uid,
            text_source = %text_source,
            iface = ?resolved_iface,
            libssl = %libssl_path.display(),
            "starting eCapture eBPF uprobe capture"
        );

        let child = cmd
            .spawn()
            .with_context(|| format!("无法启动 ecapture: {}", bin.display()))?;

        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
            AgentEvent::Console {
                level: "info".into(),
                text: format!(
                    "已启动 eBPF 无侵入捕获 (UID={uid}, user={user_id}, source={text_source}, iface={}, libssl={})",
                    resolved_iface.as_deref().unwrap_or("n/a"),
                    libssl_path.display()
                ),
            },
        )));
        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
            AgentEvent::LibraryDetected {
                protocol: "tls".into(),
                library: format!(
                    "{} (eBPF)",
                    libssl_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("libssl.so")
                ),
                message: format!("eCapture uprobe attached ({text_source})"),
                path: libssl_path.to_string_lossy().into_owned(),
            },
        )));

        let quic_guard = if options.quic_fallback_tcp {
            let g = QuicFallbackGuard::install(uid);
            let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                AgentEvent::Console {
                    level: "info".into(),
                    text: format!(
                        "已对 UID={uid} 临时启用 QUIC 回退 TCP（屏蔽 UDP 443，停止抓包自动恢复）"
                    ),
                },
            )));
            Some(g)
        } else {
            None
        };

        let shared = Arc::new(EcaptureShared {
            stop_requested: AtomicBool::new(false),
            child: Mutex::new(Some(child)),
            extra_children: Mutex::new(Vec::new()),
            attached_pids: Mutex::new(Vec::new()),
        });

        // Auto-discover app-bundled TLS libraries when user did not manually pin a single `--libssl`:
        // 1) Bundled OpenSSL shared libs (e.g. WeChat's `libssl.so` OpenSSL 1.1.1l) -> parallel `ecapture` hook sidecar
        // 2) Stripped static BoringSSL libs (WeChat Mini Program `libcronet*.so`, `libxwebcore.so`, `libflutter.so`)
        //    -> isolated tracefs `uprobe_events` keylog extractor + pure-Rust live AF_PACKET TLS 1.2/1.3 decryptor!
        let mut extra_threads = Vec::new();
        let mut uprobe_sidecar = None;
        if cfg_libssl.is_none() {
            let (bundled_openssl, boringssl_probes) =
                discover_package_tls_libraries(&options.target_package, uid);

            for (idx, (ossl_path, ossl_ver)) in bundled_openssl.into_iter().take(2).enumerate() {
                let extra_jsonl = run_dir.join(format!("ecap_{stamp}_x{idx}.jsonl"));
                let _ = fs::remove_file(&extra_jsonl);
                if File::create(&extra_jsonl).is_err() {
                    continue;
                }
                set_private_file_perms(&extra_jsonl);

                let mut ecmd = Command::new(&bin);
                ecmd.arg("tls")
                    .arg("-m")
                    .arg("text")
                    .arg("--text-source")
                    .arg("hook")
                    .arg("-u")
                    .arg(uid.to_string())
                    .arg("--libssl")
                    .arg(&ossl_path)
                    .arg("--output")
                    .arg(&extra_jsonl)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if !ossl_ver.is_empty() {
                    ecmd.arg("--ssl_version").arg(&ossl_ver);
                }

                match ecmd.spawn() {
                    Ok(extra_child) => {
                        info!(
                            lib = %ossl_path.display(),
                            version = %ossl_ver,
                            uid,
                            "started bundled OpenSSL eCapture sidecar"
                        );
                        let lib_short = ossl_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("libssl.so")
                            .to_string();
                        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                            AgentEvent::Console {
                                level: "info".into(),
                                text: format!(
                                    "已联动挂载应用自带 OpenSSL 库：{lib_short} ({})",
                                    if ossl_ver.is_empty() { "auto" } else { &ossl_ver }
                                ),
                            },
                        )));
                        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                            AgentEvent::LibraryDetected {
                                protocol: "tls".into(),
                                library: if ossl_ver.is_empty() {
                                    format!("{lib_short} (eBPF)")
                                } else {
                                    format!("{lib_short} ({ossl_ver})")
                                },
                                message: "bundled OpenSSL eCapture uprobe attached".into(),
                                path: ossl_path.to_string_lossy().into_owned(),
                            },
                        )));
                        shared.extra_children.lock().push(extra_child);
                        let shared_ex = Arc::clone(&shared);
                        let pkg_ex = options.target_package.clone();
                        let tx_ex = tx.clone();
                        if let Ok(eh) = thread::Builder::new()
                            .name(format!("fricap-ecap-x{idx}"))
                            .spawn(move || {
                                run_extra_ecapture_tail(shared_ex, extra_jsonl, pkg_ex, tx_ex);
                            })
                        {
                            extra_threads.push(eh);
                        }
                    }
                    Err(e) => {
                        warn!(lib = %ossl_path.display(), error = %e, "failed to start bundled OpenSSL sidecar");
                        let _ = fs::remove_file(&extra_jsonl);
                    }
                }
            }

            if !boringssl_probes.is_empty() {
                match UprobeTlsSidecar::start(
                    boringssl_probes,
                    uid,
                    options.target_package.clone(),
                    tx.clone(),
                ) {
                    Ok(sidecar) => {
                        uprobe_sidecar = Some(sidecar);
                    }
                    Err(e) => {
                        warn!(error = %e, "failed to start BoringSSL uprobe TLS sidecar");
                    }
                }
            }
        }

        let shared_worker = Arc::clone(&shared);
        let target_pkg = options.target_package.clone();
        let do_spawn = options.spawn;
        let is_pcapng_mode = text_source == "pcapng";

        let handle = thread::Builder::new()
            .name("fricap-ecapture".to_string())
            .spawn(move || {
                run_ecapture_loop(
                    shared_worker,
                    jsonl_path,
                    keylog_path,
                    target_pkg,
                    user_id,
                    do_spawn,
                    is_pcapng_mode,
                    tx,
                );
            })
            .context("failed to spawn ecapture reader thread")?;

        Ok(Box::new(EcaptureHandle {
            shared,
            thread: Mutex::new(Some(handle)),
            extra_threads: Mutex::new(extra_threads),
            uprobe_sidecar: Mutex::new(uprobe_sidecar),
            quic_guard: Mutex::new(quic_guard),
        }))
    }
}

fn run_extra_ecapture_tail(
    shared: Arc<EcaptureShared>,
    jsonl_path: PathBuf,
    target_pkg: String,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
) {
    let Ok(mut jsonl_file) = OpenOptions::new().read(true).open(&jsonl_path) else {
        return;
    };
    let mut raw_buf = [0u8; 16 * 1024];
    let mut line_acc: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut seen_pids: BTreeSet<u32> = BTreeSet::new();

    while !shared.stop_requested.load(Ordering::SeqCst) {
        let read_bytes = jsonl_file.read(&mut raw_buf).unwrap_or(0);
        if read_bytes > 0 {
            line_acc.extend_from_slice(&raw_buf[..read_bytes]);
            while let Some(nl) = line_acc.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_acc.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&raw_line).trim().to_string();
                if line.is_empty() {
                    continue;
                }
                if let Some(ParsedEcapLine::Datalog { pid, event }) =
                    parse_ecapture_jsonl_line(&line, false)
                {
                    if pid > 0 && seen_pids.insert(pid) {
                        shared.attached_pids.lock().push(pid);
                        let _ = tx.send(SessionRuntimeEvent::ProcessAttached {
                            pid,
                            name: target_pkg.clone(),
                        });
                    }
                    let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                        AgentEvent::Datalog(event),
                    )));
                }
            }
        } else {
            thread::sleep(Duration::from_millis(60));
        }
    }
    let _ = fs::remove_file(&jsonl_path);
}

#[allow(clippy::too_many_arguments)]
fn run_ecapture_loop(
    shared: Arc<EcaptureShared>,
    jsonl_path: PathBuf,
    keylog_path: PathBuf,
    target_pkg: String,
    user_id: u32,
    do_spawn: bool,
    is_pcapng_mode: bool,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
) {
    let start = Instant::now();
    let mut jsonl_file = match OpenOptions::new().read(true).open(&jsonl_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = tx.send(SessionRuntimeEvent::Failed {
                error: format!("无法打开 ecapture 输出流: {e}"),
            });
            return;
        }
    };
    let mut keylog_pos: u64 = 0;
    let mut raw_buf = [0u8; 16 * 1024];
    let mut line_acc: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut seen_pids: BTreeSet<u32> = BTreeSet::new();
    let mut launched_app = !do_spawn;
    let mut probe_ready = false;

    loop {
        if shared.stop_requested.load(Ordering::SeqCst) {
            break;
        }

        // Read newly appended JSONL bytes safely as raw bytes so partial multi-byte UTF-8
        // sequences across chunk boundaries never trigger InvalidData errors.
        let read_bytes = jsonl_file.read(&mut raw_buf).unwrap_or(0);
        if read_bytes > 0 {
            line_acc.extend_from_slice(&raw_buf[..read_bytes]);
            while let Some(nl) = line_acc.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_acc.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&raw_line).trim().to_string();
                if line.is_empty() {
                    continue;
                }
                if let Some(parsed) = parse_ecapture_jsonl_line(&line, is_pcapng_mode) {
                    match parsed {
                        ParsedEcapLine::ProbeReady => {
                            probe_ready = true;
                        }
                        ParsedEcapLine::Log { level, text } => {
                            if level == "warn" || level == "error" || text.contains("probe started") {
                                let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                                    AgentEvent::Console { level, text },
                                )));
                            }
                        }
                        ParsedEcapLine::Datalog { pid, event } => {
                            if pid > 0 && seen_pids.insert(pid) {
                                shared.attached_pids.lock().push(pid);
                                let _ = tx.send(SessionRuntimeEvent::ProcessAttached {
                                    pid,
                                    name: target_pkg.clone(),
                                });
                            }
                            let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                                AgentEvent::Datalog(event),
                            )));
                        }
                    }
                }
            }
        }

        // Tail keylog file in pcapng mode
        if is_pcapng_mode {
            if let Ok(mut kf) = File::open(&keylog_path) {
                if kf.seek(SeekFrom::Start(keylog_pos)).is_ok() {
                    let mut reader = BufReader::new(kf);
                    let mut kline = String::new();
                    while let Ok(n) = reader.read_line(&mut kline) {
                        if n == 0 {
                            break;
                        }
                        if !kline.ends_with('\n') {
                            break;
                        }
                        keylog_pos += n as u64;
                        let trimmed = kline.trim();
                        if !trimmed.is_empty() && !trimmed.starts_with('#') {
                            let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                                AgentEvent::Keylog {
                                    protocol: "tls".into(),
                                    line: trimmed.to_string(),
                                },
                            )));
                        }
                        kline.clear();
                    }
                }
            }
        }

        // Trigger clean cold-launch (without ptrace!) once eBPF probes are ready
        if !launched_app && (probe_ready || start.elapsed() >= Duration::from_millis(2200)) {
            launched_app = true;
            let pkg_clone = target_pkg.clone();
            let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                AgentEvent::Console {
                    level: "info".into(),
                    text: if user_id > 0 {
                        format!("eBPF 探针就绪，正在无 ptrace 冷启动 {pkg_clone} [分身 user {user_id}] ...")
                    } else {
                        format!("eBPF 探针就绪，正在无 ptrace 冷启动 {pkg_clone} ...")
                    },
                },
            )));
            thread::spawn(move || {
                cold_launch_package_without_ptrace(&pkg_clone, user_id);
            });
        }

        // Check if ecapture child exited unexpectedly
        let mut child_missing = false;
        let exited = {
            let mut guard = shared.child.lock();
            match guard.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => {
                        guard.take();
                        Some(status)
                    }
                    _ => None,
                },
                None => {
                    child_missing = true;
                    None
                }
            }
        };
        if child_missing {
            break;
        }
        if let Some(status) = exited {
            if !shared.stop_requested.load(Ordering::SeqCst) {
                warn!(?status, "ecapture child exited unexpectedly");
                let _ = tx.send(SessionRuntimeEvent::Failed {
                    error: format!("ecapture 进程提前退出 ({status})"),
                });
                let _ = fs::remove_file(&jsonl_path);
                let _ = fs::remove_file(&keylog_path);
                return;
            }
            break;
        }

        if read_bytes == 0 {
            thread::sleep(Duration::from_millis(60));
        }
    }

    // Ensure child process is terminated cleanly if loop exited due to duration limit
    if let Some(mut child) = shared.child.lock().take() {
        #[cfg(unix)]
        unsafe {
            libc::kill(child.id() as i32, libc::SIGINT);
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(60)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }

    let _ = fs::remove_file(&jsonl_path);
    let _ = fs::remove_file(&keylog_path);

    let _ = tx.send(SessionRuntimeEvent::Stopped {
        reason: if shared.stop_requested.load(Ordering::SeqCst) {
            "stopped".to_string()
        } else {
            "duration_reached".to_string()
        },
    });
}

pub(crate) enum ParsedEcapLine {
    ProbeReady,
    Log { level: String, text: String },
    Datalog { pid: u32, event: DatalogEvent },
}

/// Parses one JSONL line emitted by `ecapture v2.x` (`--output <file>`).
pub(crate) fn parse_ecapture_jsonl_line(line: &str, is_pcapng_mode: bool) -> Option<ParsedEcapLine> {
    let val: Value = serde_json::from_str(line).ok()?;
    let log_type = val.get("log_type").and_then(Value::as_str)?;

    if log_type == "LOG_TYPE_PROCESS_LOG" {
        let run_log = val.get("run_log").and_then(Value::as_str)?;
        if let Ok(inner) = serde_json::from_str::<Value>(run_log) {
            let level = inner
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("info")
                .to_string();
            let msg = inner
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if msg.contains("probe started successfully") || msg.contains("Perf event reader started") {
                return Some(ParsedEcapLine::ProbeReady);
            }
            if !msg.is_empty() {
                debug!(level = %level, msg = %msg, "ecapture log");
                return Some(ParsedEcapLine::Log { level, text: msg });
            }
        }
        return None;
    }

    if log_type != "LOG_TYPE_EVENT" {
        return None;
    }

    let text_obj = val.get("event_payload")?.get("text")?;
    let payload_b64 = text_obj.get("payload").and_then(Value::as_str)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload_b64.trim())
        .ok()?;
    let raw_bytes = extract_raw_bytes_from_ecapture_payload(&decoded, is_pcapng_mode)?;
    if raw_bytes.is_empty() {
        return None;
    }

    let pid = text_obj
        .get("pid")
        .and_then(|v| v.as_str().and_then(|s| s.parse::<u32>().ok()).or_else(|| v.as_u64().map(|n| n as u32)))
        .unwrap_or(0);
    let uuid = text_obj
        .get("uuid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let pname = text_obj
        .get("pname")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let src_ip = text_obj
        .get("src_ip")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0.0")
        .to_string();
    let dst_ip = text_obj
        .get("dst_ip")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0.0")
        .to_string();
    let src_port = text_obj
        .get("src_port")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;
    let dst_port = text_obj
        .get("dst_port")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u16;

    let dir_raw = text_obj
        .get("direction")
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_write = matches!(
        dir_raw.to_ascii_lowercase().as_str(),
        "request" | "write" | "client_to_server" | "egress"
    );
    let (function, direction) = if is_write {
        ("SSL_write".to_string(), Some("write".to_string()))
    } else {
        ("SSL_read".to_string(), Some("read".to_string()))
    };

    let ss_family = if src_ip.contains(':') || dst_ip.contains(':') {
        "AF_INET6".to_string()
    } else {
        "AF_INET".to_string()
    };

    // In pcapng mode `uuid` is a stable per-connection identifier; in hook mode group by PID + thread comm.
    let ssl_session_id = if is_pcapng_mode && !uuid.is_empty() {
        uuid
    } else if !pname.is_empty() {
        format!("ebpf-hook-{pid}-{pname}")
    } else {
        format!("ebpf-hook-{pid}")
    };

    let sni = text_obj
        .get("tls")
        .and_then(|t| t.get("server_name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let library = if !sni.is_empty() {
        Some(format!("eBPF/BoringSSL ({sni})"))
    } else {
        Some("eBPF/BoringSSL".to_string())
    };

    let event = DatalogEvent {
        protocol: "tls".to_string(),
        function,
        src_addr: AddrField::Text(src_ip),
        dst_addr: AddrField::Text(dst_ip),
        src_port,
        dst_port,
        ss_family,
        ssl_session_id,
        client_random: String::new(),
        stream_id: None,
        quic_scid: String::new(),
        quic_dcid: String::new(),
        http3_headers: None,
        quic_stream_type: None,
        direction,
        quic_payload: None,
        quic_midstream: None,
        stream_offset: None,
        fin: None,
        library,
        held_ms: None,
        data: Bytes::from(raw_bytes),
    };

    Some(ParsedEcapLine::Datalog { pid, event })
}

fn extract_raw_bytes_from_ecapture_payload(decoded: &[u8], is_pcapng_mode: bool) -> Option<Vec<u8>> {
    let nl = decoded.iter().position(|&b| b == b'\n')?;
    let header = std::str::from_utf8(&decoded[..nl]).unwrap_or("");
    let body = &decoded[nl + 1..];

    if is_pcapng_mode || header.contains("encoding=hex") {
        // Hex-encoded raw TLS stream bytes after the metadata header line.
        let cleaned: Vec<u8> = body
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        hex::decode(&cleaned).ok()
    } else {
        // Hook mode emits raw decrypted bytes directly after the header line.
        Some(body.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pcapng_raw_hex_event() {
        let header = "[2026-12-29T23:46:25Z] tls client_to_server 172.19.0.1:56448 -> 198.18.0.59:443 pid=26040 encoding=hex\n505249202a20485454502f322e300d0a0d0a534d0d0a0d0a\n\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(header.as_bytes());
        let line = serde_json::json!({
            "log_type": "LOG_TYPE_EVENT",
            "event_payload": {
                "capture_format": "CAPTURE_FORMAT_TEXT",
                "text": {
                    "uuid": "0-0-/172.19.0.1:56448--198.18.0.59:443/tcp#5",
                    "src_ip": "172.19.0.1",
                    "src_port": 56448,
                    "dst_ip": "198.18.0.59",
                    "dst_port": 443,
                    "pid": "26040",
                    "pname": "game.wostore.cn",
                    "direction": "request",
                    "payload": b64,
                    "tls": { "server_name": "game.wostore.cn" }
                }
            },
            "module": "tls"
        })
        .to_string();

        match parse_ecapture_jsonl_line(&line, true) {
            Some(ParsedEcapLine::Datalog { pid, event }) => {
                assert_eq!(pid, 26040);
                assert_eq!(event.function, "SSL_write");
                assert_eq!(event.dst_port, 443);
                assert_eq!(&event.data[..], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            }
            _ => panic!("expected parsed datalog event"),
        }
    }

    #[test]
    fn parses_hook_raw_event() {
        let raw = b"[2026-12-29 23:41:33.247] PID:19486 TID:19538 Comm:game.wostore.cn FD:0 WRITE (24 bytes):\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        let line = serde_json::json!({
            "log_type": "LOG_TYPE_EVENT",
            "event_payload": {
                "capture_format": "CAPTURE_FORMAT_TEXT",
                "text": {
                    "uuid": "19486_19538_109294609962056",
                    "pid": "19486",
                    "pname": "game.wostore.cn",
                    "direction": "write",
                    "payload": b64
                }
            },
            "module": "tls"
        })
        .to_string();

        match parse_ecapture_jsonl_line(&line, false) {
            Some(ParsedEcapLine::Datalog { pid, event }) => {
                assert_eq!(pid, 19486);
                assert_eq!(event.function, "SSL_write");
                assert_eq!(&event.data[..], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            }
            _ => panic!("expected parsed hook datalog event"),
        }
    }
}
