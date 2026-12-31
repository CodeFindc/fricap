use std::fs;
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Path, Query, Request, State,
    },
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::CorsLayer;

use fricap_analysis::{
    analyze_flows, build_digest, diff_flows, find_canary_values, AnalysisOptions, CanaryQuery,
};
use fricap_frida::{probe_package_installed, CaptureSessionOptions};
use fricap_proto::{
    decode_grpc_frames, decode_protobuf, looks_like_protobuf, parse_filter, Flow, FlowSummary,
    Severity,
};

use crate::replay::{execute_replay, ReplayRequest};
use crate::state::{AppSettings, AppState, StreamEvent};

const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 256 * 1024;

fn base_routes(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/packages", get(list_packages))
        .route("/api/probe", post(probe_app))
        .route("/api/scripts", get(list_scripts).post(save_script))
        .route("/api/scripts/{name}", delete(delete_script))
        .route("/api/capture/start", post(start_capture))
        .route("/api/capture/stop", post(stop_capture))
        .route("/api/capture/phase", post(mark_phase))
        .route("/api/capture/status", get(capture_status))
        .route("/api/stream", get(stream_jsonl))
        .route("/api/ws", get(stream_ws))
        .route("/api/sessions", get(list_sessions))
        .route("/api/sessions/export-all", post(export_all_sessions))
        .route("/api/sessions/download-all", get(download_all_sessions))
        .route(
            "/api/sessions/{id}",
            get(get_session).patch(patch_session).delete(delete_session),
        )
        .route("/api/sessions/{id}/flows", get(list_flows))
        .route("/api/sessions/{id}/flows/{fid}", get(get_flow_detail))
        .route("/api/sessions/{id}/flows/{fid}/replay", post(replay_flow))
        .route(
            "/api/sessions/{id}/flows/{fid}/export",
            post(export_single_flow),
        )
        .route("/api/sessions/{id}/digest", get(get_digest))
        .route("/api/sessions/{id}/findings", get(get_findings))
        .route("/api/sessions/{id}/canary", post(run_canary))
        .route("/api/sessions/{id}/export", post(export_session))
        .route("/api/sessions/{id}/download/{kind}", get(download_artifact))
        .route("/api/replay", post(replay_custom))
        .route("/api/diff", post(run_diff))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state)
}

/// Root-only Unix Domain Socket router (no permissive CORS).
pub fn build_router(state: AppState) -> Router {
    base_routes(state)
}

/// Local PC dev-server router allowing only explicit loopback origins.
pub fn build_dev_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://127.0.0.1:8899"),
            HeaderValue::from_static("http://localhost:8899"),
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:5173"),
        ])
        .allow_methods(tower_http::cors::Any)
        .allow_headers(tower_http::cors::Any);
    base_routes(state).layer(cors)
}

/// Authenticated PC collaboration TCP loopback router requiring `Authorization: Bearer <token>`
/// (or `?token=<token>` for WebSocket / file downloads). Disallows cross-origin browser requests.
#[allow(dead_code)]
pub fn build_pc_collab_router(state: AppState, token: String) -> Router {
    let expected = Arc::new(token);
    base_routes(state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let expected = Arc::clone(&expected);
        async move {
            let bearer = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "));
            let query_tok = req.uri().query().and_then(|q| {
                q.split('&')
                    .find_map(|pair| pair.strip_prefix("token="))
            });
            let supplied = bearer.or(query_tok).unwrap_or("");
            if !constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"ok": false, "error": "unauthorized: valid Bearer token required"})),
                )
                    .into_response();
            }
            next.run(req).await
        }
    }))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 200 || pkg.starts_with('-') || !pkg.contains('.') {
        return false;
    }
    pkg.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn is_valid_script_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || !name.ends_with(".js")
        || name.contains("..")
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

async fn health(State(st): State<AppState>) -> Json<Value> {
    let selinux = fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .map(|s| if s.trim() == "1" { "Enforcing" } else { "Permissive" })
        .unwrap_or("Unknown");
    let active = st.active.read().as_ref().map(|a| a.meta.clone());
    let has_tcpdump = st.resolve_tcpdump_binary().is_some();
    let has_agent = st.assets_dir.join("fritap_agent.js").exists();
    let has_ecapture = fricap_frida::detect_ecapture_binary(&st.data_dir).is_some();
    let has_ebpf_uprobe = fricap_frida::detect_ebpf_uprobe_support();
    let backend_name = if st.is_mock_mode {
        "mock-preview"
    } else if let Some(ref b) = st.backend {
        b.name()
    } else {
        "ecapture-ebpf"
    };
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "agent_abi": 3,
        "fritap_ref": "eBPF / eCapture",
        "backend": backend_name,
        "frida_enabled": st.backend.is_some(),
        "mock_mode": st.is_mock_mode,
        "selinux": selinux,
        "has_agent": has_agent,
        "has_tcpdump": has_tcpdump,
        "has_ecapture": has_ecapture,
        "has_ebpf_uprobe": has_ebpf_uprobe,
        "sdk_signatures": st.attribution.sdk_count(),
        "trackers": st.attribution.tracker_count(),
        "data_dir": st.data_dir.to_string_lossy(),
        "active_session": active,
    }))
}

async fn get_settings(State(st): State<AppState>) -> Json<AppSettings> {
    Json(st.settings.read().clone())
}

async fn put_settings(
    State(st): State<AppState>,
    Json(new_settings): Json<AppSettings>,
) -> impl IntoResponse {
    match st.save_settings(new_settings.clone()) {
        Ok(()) => (StatusCode::OK, Json(json!({"ok": true, "settings": new_settings}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn list_packages(State(st): State<AppState>) -> Json<Value> {
    if st.is_mock_mode {
        return Json(json!({
            "packages": [
                {"packageName": "com.example.shop", "appLabel": "示例商城", "isSystem": false, "running": true, "pids": [18432], "uid": 10234},
                {"packageName": "com.android.chrome", "appLabel": "Chrome", "isSystem": true, "running": true, "pids": [9421], "uid": 10112},
                {"packageName": "com.example.flutter", "appLabel": "Flutter Demo", "isSystem": false, "running": false, "pids": [], "uid": 10288},
                {"packageName": "org.telegram.messenger", "appLabel": "Telegram", "isSystem": false, "running": true, "pids": [21044], "uid": 10240}
            ]
        }));
    }

    let pkgs = tokio::task::spawn_blocking(|| {
        let running_by_uid = scan_running_android_pids_by_uid();
        let out = std::process::Command::new("pm")
            .args(["list", "packages", "-U"])
            .output();
        let mut pkgs = Vec::new();
        if let Ok(output) = out {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let Some(rest) = line.strip_prefix("package:") else {
                    continue;
                };
                let mut parts = rest.split(" uid:");
                let pkg = parts.next().unwrap_or("").trim().to_string();
                let uid_str = parts.next().unwrap_or("").trim();
                if pkg.is_empty() {
                    continue;
                }
                let mut uids: Vec<u32> = uid_str
                    .split(',')
                    .filter_map(|s| s.trim().parse::<u32>().ok())
                    .collect();
                if uids.is_empty() {
                    uids.push(0);
                }
                for uid in uids {
                    let user_id = uid / 100_000;
                    let is_clone = user_id > 0;
                    let pids = running_by_uid
                        .get(&(pkg.clone(), uid))
                        .cloned()
                        .unwrap_or_default();
                    let base_label = pkg.rsplit('.').next().unwrap_or(&pkg);
                    let app_label = if is_clone {
                        format!("{base_label} [分身 {user_id}]")
                    } else {
                        base_label.to_string()
                    };
                    pkgs.push(json!({
                        "packageName": pkg,
                        "appLabel": app_label,
                        "isSystem": false,
                        "running": !pids.is_empty(),
                        "pids": pids,
                        "uid": uid,
                        "userId": user_id,
                        "isClone": is_clone,
                    }));
                }
            }
        }
        pkgs
    })
    .await
    .unwrap_or_default();
    Json(json!({ "packages": pkgs }))
}

fn scan_running_android_pids_by_uid() -> std::collections::BTreeMap<(String, u32), Vec<u32>> {
    let mut map: std::collections::BTreeMap<(String, u32), Vec<u32>> =
        std::collections::BTreeMap::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return map;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Ok(raw) = fs::read_to_string(e.path().join("cmdline")) {
            let cmd = raw.split('\0').next().unwrap_or("").trim();
            if cmd.contains('.') && !cmd.starts_with('/') {
                let pkg = cmd.split(':').next().unwrap_or(cmd).to_string();
                let uid = fs::read_to_string(e.path().join("status"))
                    .ok()
                    .and_then(|st| {
                        st.lines()
                            .find(|l| l.starts_with("Uid:"))
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|s| s.parse::<u32>().ok())
                    })
                    .unwrap_or(0);
                map.entry((pkg, uid)).or_default().push(pid);
            }
        }
    }
    map
}

fn scan_running_android_pids() -> std::collections::BTreeMap<String, Vec<u32>> {
    let mut map: std::collections::BTreeMap<String, Vec<u32>> = std::collections::BTreeMap::new();
    for ((pkg, _uid), pids) in scan_running_android_pids_by_uid() {
        map.entry(pkg).or_default().extend(pids);
    }
    map
}

#[derive(Deserialize)]
struct ProbeReq {
    package: String,
}

async fn probe_app(State(st): State<AppState>, Json(req): Json<ProbeReq>) -> impl IntoResponse {
    let pkg = req.package.trim().to_string();
    if !is_valid_package_name(&pkg) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "无效的 Android 包名格式"})),
        );
    }

    if st.is_mock_mode {
        let libs = if pkg.contains("flutter") {
            vec!["libflutter.so".into(), "libapp.so".into()]
        } else {
            vec!["libcronet.128.so".into(), "libconscrypt_jni.so".into()]
        };
        let report = fricap_frida::probe::classify_libraries(&pkg, vec![18432], &libs);
        return (StatusCode::OK, Json(json!({"ok": true, "report": report})));
    }

    let report = tokio::task::spawn_blocking(move || {
        let running = scan_running_android_pids();
        let pids = running.get(&pkg).cloned().unwrap_or_default();
        let mut apk_paths = Vec::new();
        if let Ok(out) = std::process::Command::new("pm")
            .args(["path", &pkg])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(p) = line.strip_prefix("package:") {
                    apk_paths.push(p.trim().to_string());
                }
            }
        }
        probe_package_installed(&pkg, pids, &apk_paths)
    })
    .await;

    match report {
        Ok(r) => (StatusCode::OK, Json(json!({"ok": true, "report": r}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn list_scripts(State(st): State<AppState>) -> Json<Value> {
    let mut list = Vec::new();
    if let Ok(rd) = fs::read_dir(st.data_dir.join("custom_scripts")) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("js") {
                let name = e.file_name().to_string_lossy().into_owned();
                let content = fs::read_to_string(&p).unwrap_or_default();
                let size = content.len();
                list.push(json!({"name": name, "size": size, "content": content}));
            }
        }
    }
    Json(json!({"scripts": list}))
}

#[derive(Deserialize)]
struct SaveScriptReq {
    name: String,
    content: String,
}

async fn save_script(State(st): State<AppState>, Json(req): Json<SaveScriptReq>) -> impl IntoResponse {
    let safe_name = req.name.trim();
    if !is_valid_script_name(safe_name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "脚本名仅允许字母/数字/._-，不能以 . 开头，且必须以 .js 结尾"})),
        );
    }
    if req.content.len() > MAX_SCRIPT_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"ok": false, "error": "脚本大小超过 256 KiB 上限"})),
        );
    }
    let p = st.data_dir.join("custom_scripts").join(safe_name);
    match fs::write(&p, req.content) {
        Ok(()) => (StatusCode::OK, Json(json!({"ok": true, "name": safe_name}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn delete_script(State(st): State<AppState>, Path(name): Path<String>) -> impl IntoResponse {
    if !is_valid_script_name(&name) {
        return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": "invalid name"})));
    }
    let p = st.data_dir.join("custom_scripts").join(&name);
    let _ = fs::remove_file(p);
    (StatusCode::OK, Json(json!({"ok": true})))
}

async fn start_capture(
    State(st): State<AppState>,
    Json(opts): Json<CaptureSessionOptions>,
) -> impl IntoResponse {
    let pkg = opts.target_package.trim();
    if !is_valid_package_name(pkg) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "无效的目标应用包名格式"})),
        );
    }
    if opts
        .also_packages
        .iter()
        .any(|p| !p.trim().is_empty() && !is_valid_package_name(p.trim()))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "关联包名列表中存在无效的 Android 包名"})),
        );
    }
    match st.start_capture(opts) {
        Ok(meta) => (StatusCode::OK, Json(json!({"ok": true, "session": meta}))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn stop_capture(State(st): State<AppState>) -> impl IntoResponse {
    match tokio::task::spawn_blocking(move || st.stop_capture()).await {
        Ok(Ok(meta)) => (StatusCode::OK, Json(json!({"ok": true, "session": meta}))),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

#[derive(Deserialize)]
struct PhaseReq {
    label: String,
}

async fn mark_phase(State(st): State<AppState>, Json(req): Json<PhaseReq>) -> impl IntoResponse {
    match st.mark_phase(&req.label) {
        Ok(marker) => (StatusCode::OK, Json(json!({"ok": true, "phase": marker}))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn capture_status(State(st): State<AppState>) -> Json<Value> {
    let guard = st.active.read();
    if let Some(ref act) = *guard {
        let logs: Vec<Value> = act
            .console_logs
            .iter()
            .rev()
            .take(40)
            .rev()
            .map(|(l, t)| json!({"level": l, "text": t}))
            .collect();
        Json(json!({
            "running": true,
            "session": act.meta,
            "logs": logs,
        }))
    } else {
        Json(json!({
            "running": false,
            "session": null,
            "logs": [],
        }))
    }
}

/// Chunked JSONL live event stream (used by `fricapctl stream` via `kernelsu.spawn`).
async fn stream_jsonl(State(st): State<AppState>) -> Response {
    let rx = st.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|res| async move {
        match res {
            Ok(ev) => serde_json::to_string(&ev)
                .ok()
                .map(|line| Ok::<Bytes, std::convert::Infallible>(Bytes::from(format!("{line}\n")))),
            Err(_) => None,
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn stream_ws(State(st): State<AppState>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(st, socket))
}

async fn handle_ws(st: AppState, mut socket: WebSocket) {
    let mut rx = st.events_tx.subscribe();
    let initial_line = {
        st.active
            .read()
            .as_ref()
            .and_then(|act| serde_json::to_string(&StreamEvent::Status(act.meta.clone())).ok())
    };
    if let Some(line) = initial_line {
        let _ = socket.send(Message::Text(line.into())).await;
    }
    while let Ok(ev) = rx.recv().await {
        if let Ok(line) = serde_json::to_string(&ev) {
            if socket.send(Message::Text(line.into())).await.is_err() {
                break;
            }
        }
    }
}

async fn list_sessions(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "sessions": st.list_sessions() }))
}

async fn get_session(State(st): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    match st.load_session(&id) {
        Ok(loaded) => (StatusCode::OK, Json(json!({"ok": true, "session": loaded.meta}))),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

#[derive(Deserialize)]
struct PatchSessionReq {
    name: Option<String>,
    note: Option<String>,
}

async fn patch_session(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchSessionReq>,
) -> impl IntoResponse {
    let Ok(sdir) = st.session_dir_safe(&id) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": "invalid id"})));
    };
    let meta_path = sdir.join("meta.json");
    let Ok(raw) = fs::read_to_string(&meta_path) else {
        return (StatusCode::NOT_FOUND, Json(json!({"ok": false, "error": "session not found"})));
    };
    let Ok(mut meta) = serde_json::from_str::<crate::state::SessionMeta>(&raw) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"ok": false, "error": "corrupt meta"})));
    };
    if let Some(n) = req.name {
        meta.name = n;
    }
    if let Some(note) = req.note {
        meta.note = note;
    }
    let _ = fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap_or_default());
    st.cached_sessions.write().remove(&id);
    st.cached_session_order.write().retain(|x| x != &id);
    (StatusCode::OK, Json(json!({"ok": true, "session": meta})))
}

async fn delete_session(State(st): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    if st.active.read().as_ref().map(|a| a.meta.id.as_str()) == Some(id.as_str()) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"ok": false, "error": "无法删除正在运行的会话"})),
        );
    }
    let Ok(sdir) = st.session_dir_safe(&id) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": "invalid id"})));
    };
    st.cached_sessions.write().remove(&id);
    st.cached_session_order.write().retain(|x| x != &id);
    let _ = fs::remove_dir_all(sdir);
    (StatusCode::OK, Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct FlowQuery {
    filter: Option<String>,
    protocol: Option<String>,
    min_severity: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_flows(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FlowQuery>,
) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let expr = match q.filter.as_deref().map(parse_filter) {
        Some(Ok(e)) => e,
        Some(Err(err)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "error": err})),
            )
        }
        None => fricap_proto::FilterExpr::All,
    };
    let min_sev = q.min_severity.as_deref().and_then(Severity::parse_loose);

    let mut summaries: Vec<FlowSummary> = loaded
        .flows
        .iter()
        .enumerate()
        .map(|(i, f)| f.to_summary(Some(format!("f{}", i + 1))))
        .filter(|s| expr.matches_summary(s))
        .filter(|s| {
            if let Some(ref p) = q.protocol {
                let pl = p.to_ascii_lowercase();
                pl == "all" || s.protocol.to_ascii_lowercase().contains(&pl)
            } else {
                true
            }
        })
        .filter(|s| {
            if let Some(ms) = min_sev {
                s.max_severity
                    .map(|sv| sv.rank() <= ms.rank())
                    .unwrap_or(false)
            } else {
                true
            }
        })
        .collect();

    let total = summaries.len();
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(200).min(1000);
    summaries = summaries.into_iter().skip(offset).take(limit).collect();

    (
        StatusCode::OK,
        Json(json!({"ok": true, "total": total, "flows": summaries})),
    )
}

#[derive(Deserialize)]
struct FlowDetailQuery {
    show_values: Option<bool>,
}

async fn get_flow_detail(
    State(st): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    Query(q): Query<FlowDetailQuery>,
) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let found = if let Some(num_str) = fid.strip_prefix('f') {
        num_str
            .parse::<usize>()
            .ok()
            .and_then(|n| loaded.flows.get(n.saturating_sub(1)))
            .or_else(|| loaded.flows.iter().find(|f| f.flow_id == fid))
    } else {
        loaded.flows.iter().find(|f| f.flow_id == fid)
    };
    let Some(flow) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "error": "flow not found"})),
        );
    };

    let show_values = q.show_values.unwrap_or(false);
    let findings = loaded
        .findings_by_flow
        .get(&flow.flow_id)
        .cloned()
        .unwrap_or_else(|| {
            fricap_analysis::analyze_flow(
                flow,
                &AnalysisOptions {
                    show_values,
                    ..Default::default()
                },
            )
        });

    let curl = build_curl_command(flow);
    let req_view = flow.request.as_ref().map(|r| build_body_view(&r.body, &r.content_type));
    let resp_view = flow.response.as_ref().map(|r| build_body_view(&r.body, &r.content_type));
    let (req_body_b64, req_body_is_binary) = flow
        .request
        .as_ref()
        .map(|r| {
            if r.body.is_empty() {
                (None, false)
            } else {
                use base64::Engine;
                let is_bin = std::str::from_utf8(&r.body).is_err();
                let b64 = if r.body.len() <= 2 * 1024 * 1024 {
                    Some(base64::engine::general_purpose::STANDARD.encode(&r.body))
                } else {
                    None
                };
                (b64, is_bin)
            }
        })
        .unwrap_or((None, false));

    let raw_hex: String = flow
        .chunks
        .iter()
        .take(8)
        .map(|c| {
            let take = c.data.len().min(256);
            format!(
                "[{} {} {}B]\n{}",
                c.direction.to_uppercase(),
                c.function,
                c.data.len(),
                format_hexdump(&c.data[..take])
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "flow": flow,
            "summary": flow.to_summary(None),
            "request_body": req_view,
            "request_body_base64": req_body_b64,
            "request_body_is_binary": req_body_is_binary,
            "response_body": resp_view,
            "raw_hexdump": raw_hex,
            "curl": curl,
            "findings": findings,
        })),
    )
}

pub(crate) fn build_body_view(body: &[u8], content_type: &str) -> Value {
    if body.is_empty() {
        return json!({"kind": "empty", "size": 0, "text": ""});
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("grpc") {
        let frames = decode_grpc_frames(body);
        return json!({"kind": "grpc", "size": body.len(), "grpc_frames": frames});
    }
    if ct.contains("protobuf") || looks_like_protobuf(body) {
        if let Ok(fields) = decode_protobuf(body) {
            return json!({"kind": "protobuf", "size": body.len(), "pb_fields": fields});
        }
    }
    if ct.starts_with("image/") && body.len() <= 2 * 1024 * 1024 {
        use base64::Engine;
        return json!({
            "kind": "image",
            "size": body.len(),
            "mime": content_type,
            "data_url": format!("data:{content_type};base64,{}", base64::engine::general_purpose::STANDARD.encode(body)),
        });
    }
    let take = body.len().min(64 * 1024);
    let text = String::from_utf8_lossy(&body[..take]).into_owned();
    if let Ok(j) = serde_json::from_str::<Value>(&text) {
        return json!({"kind": "json", "size": body.len(), "json": j, "text": text, "truncated": body.len() > take});
    }
    json!({"kind": "text", "size": body.len(), "text": text, "truncated": body.len() > take, "hexdump": format_hexdump(&body[..body.len().min(512)])})
}

fn format_hexdump(data: &[u8]) -> String {
    let mut lines = Vec::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex_part: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii_part: String = chunk
            .iter()
            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
            .collect();
        lines.push(format!("{:04x}  {:<47}  {}", i * 16, hex_part.join(" "), ascii_part));
    }
    lines.join("\n")
}

fn build_curl_command(flow: &Flow) -> String {
    let Some(ref req) = flow.request else {
        return String::new();
    };
    let mut parts = vec![format!("curl -X {} '{}'", req.method, req.url.replace('\'', "'\\''"))];
    for (k, v) in &req.headers {
        if k.starts_with(':') || k == "content-length" || k == "host" {
            continue;
        }
        parts.push(format!("-H '{}: {}'", k, v.replace('\'', "'\\''")));
    }
    if !req.body.is_empty() && req.body.len() <= 8192 {
        let text = String::from_utf8_lossy(&req.body);
        parts.push(format!("--data-raw '{}'", text.replace('\'', "'\\''")));
    }
    parts.join(" \\\n  ")
}

async fn get_digest(State(st): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let digest = build_digest(&loaded.flows, &loaded.findings, &st.attribution);
    (StatusCode::OK, Json(json!({"ok": true, "digest": digest})))
}

#[derive(Deserialize)]
struct FindingsQuery {
    show_values: Option<bool>,
    min_severity: Option<String>,
    category: Option<String>,
    source: Option<String>,
}

async fn get_findings(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FindingsQuery>,
) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let show_values = q.show_values.unwrap_or(false);
    let mut findings = if show_values {
        analyze_flows(
            &loaded.flows,
            &AnalysisOptions {
                show_values: true,
                ..Default::default()
            },
        )
    } else {
        loaded.findings
    };
    if let Some(ref ms) = q.min_severity {
        if let Some(sev) = Severity::parse_loose(ms) {
            findings.retain(|f| f.severity.rank() <= sev.rank());
        }
    }
    if let Some(ref cat) = q.category {
        let cl = cat.to_ascii_lowercase();
        if cl != "all" {
            findings.retain(|f| f.category().eq_ignore_ascii_case(&cl));
        }
    }
    if let Some(ref src) = q.source {
        let sl = src.to_ascii_lowercase();
        if sl != "all" {
            findings.retain(|f| f.source.eq_ignore_ascii_case(&sl));
        }
    }
    let id_to_ref: std::collections::BTreeMap<&str, String> = loaded
        .flows
        .iter()
        .enumerate()
        .map(|(i, f)| (f.flow_id.as_str(), format!("f{}", i + 1)))
        .collect();
    let rows: Vec<Value> = findings
        .into_iter()
        .take(500)
        .map(|f| {
            let rf = id_to_ref.get(f.flow_id.as_str()).cloned().unwrap_or_default();
            let mut v = serde_json::to_value(&f).unwrap_or(Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("flow_ref".into(), json!(rf));
                obj.insert("category".into(), json!(f.category()));
            }
            v
        })
        .collect();

    (StatusCode::OK, Json(json!({"ok": true, "findings": rows})))
}

#[derive(Deserialize)]
struct CanaryReq {
    queries: Vec<CanaryQuery>,
}

async fn run_canary(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CanaryReq>,
) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let hits = find_canary_values(&loaded.flows, &req.queries);
    (StatusCode::OK, Json(json!({"ok": true, "hits": hits})))
}

#[derive(Deserialize)]
struct DiffReq {
    session_a: String,
    session_b: Option<String>,
    phase_a: Option<String>,
    phase_b: Option<String>,
}

async fn run_diff(State(st): State<AppState>, Json(req): Json<DiffReq>) -> impl IntoResponse {
    let a = match st.load_session(&req.session_a) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let report = if let (Some(pa), Some(pb)) = (req.phase_a.as_deref(), req.phase_b.as_deref()) {
        let fa: Vec<Flow> = a
            .flows
            .iter()
            .filter(|f| f.phase.as_deref() == Some(pa))
            .cloned()
            .collect();
        let fb: Vec<Flow> = a
            .flows
            .iter()
            .filter(|f| f.phase.as_deref() == Some(pb))
            .cloned()
            .collect();
        diff_flows(pa, &fa, pb, &fb)
    } else if let Some(ref sb) = req.session_b {
        let b = match st.load_session(sb) {
            Ok(l) => l,
            Err(e) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({"ok": false, "error": e.to_string()})),
                )
            }
        };
        diff_flows(&a.meta.name, &a.flows, &b.meta.name, &b.flows)
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "请指定 session_b 或 phase_a/phase_b"})),
        );
    };
    (StatusCode::OK, Json(json!({"ok": true, "diff": report})))
}

#[derive(Deserialize)]
struct ExportReq {
    format: String, // "tap" | "pcapng" | "har" | "keylog" | "md"
    #[serde(default = "default_true")]
    include_bodies: bool,
}

fn default_true() -> bool {
    true
}

async fn export_session(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExportReq>,
) -> impl IntoResponse {
    let fmt = req.format.clone();
    let include_bodies = req.include_bodies;
    match tokio::task::spawn_blocking(move || st.export_session(&id, &fmt, include_bodies)).await {
        Ok(Ok(outcome)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "path": outcome.path.to_string_lossy(),
                "format": req.format,
                "size_bytes": outcome.size_bytes,
                "file_count": outcome.file_count,
                "files": outcome.files,
            })),
        ),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn export_all_sessions(State(st): State<AppState>) -> impl IntoResponse {
    match tokio::task::spawn_blocking(move || st.export_all_sessions()).await {
        Ok(Ok(outcome)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "path": outcome.path.to_string_lossy(),
                "size_bytes": outcome.size_bytes,
                "file_count": outcome.file_count,
                "files": outcome.files,
            })),
        ),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn download_all_sessions(State(st): State<AppState>) -> Response {
    let res = tokio::task::spawn_blocking(move || st.build_all_sessions_zip()).await;
    match res {
        Ok(Ok((bytes, _count, _files))) => {
            let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
            let fname = format!("friCap-all-sessions-{ts}.zip");
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/zip")
                .header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{fname}\""),
                )
                .body(Body::from(bytes))
                .unwrap()
        }
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn export_single_flow(
    State(st): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
) -> impl IntoResponse {
    match tokio::task::spawn_blocking(move || st.export_single_flow_json(&id, &fid)).await {
        Ok(Ok(outcome)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "path": outcome.path.to_string_lossy(),
                "size_bytes": outcome.size_bytes,
                "file_count": outcome.file_count,
                "files": outcome.files,
            })),
        ),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn replay_custom(Json(req): Json<ReplayRequest>) -> impl IntoResponse {
    match execute_replay(req).await {
        Ok(resp) => (StatusCode::OK, Json(json!({"ok": true, "replay": resp}))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

#[derive(Deserialize, Default)]
struct FlowReplayOverride {
    #[serde(default)]
    insecure_tls: bool,
    #[serde(default = "default_true")]
    follow_redirects: bool,
    #[serde(default)]
    timeout_secs: Option<u32>,
    #[serde(default)]
    proxy: Option<String>,
}

async fn replay_flow(
    State(st): State<AppState>,
    Path((id, fid)): Path<(String, String)>,
    body: Option<Json<FlowReplayOverride>>,
) -> impl IntoResponse {
    let loaded = match st.load_session(&id) {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
        }
    };
    let found = if let Some(num_str) = fid.strip_prefix('f') {
        num_str
            .parse::<usize>()
            .ok()
            .and_then(|n| loaded.flows.get(n.saturating_sub(1)))
            .or_else(|| loaded.flows.iter().find(|f| f.flow_id == fid))
    } else {
        loaded.flows.iter().find(|f| f.flow_id == fid)
    };
    let Some(flow) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "error": "flow not found"})),
        );
    };
    let Some(ref req) = flow.request else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "该流量不是 HTTP/HTTPS 请求，无法重放"})),
        );
    };

    let ov = body.map(|b| b.0).unwrap_or_default();
    let (body_str, body_encoding) = if req.body.is_empty() {
        (String::new(), None)
    } else if let Ok(text) = std::str::from_utf8(&req.body) {
        (text.to_string(), Some("text".to_string()))
    } else {
        use base64::Engine;
        (
            base64::engine::general_purpose::STANDARD.encode(&req.body),
            Some("base64".to_string()),
        )
    };

    let replay_req = ReplayRequest {
        method: req.method.clone(),
        url: req.url.clone(),
        headers: req.headers.clone(),
        body: body_str,
        body_encoding,
        insecure_tls: ov.insecure_tls,
        follow_redirects: ov.follow_redirects,
        timeout_secs: ov.timeout_secs.unwrap_or(15),
        proxy: ov.proxy,
        http2: req.protocol.contains('2'),
    };
    match execute_replay(replay_req).await {
        Ok(resp) => (StatusCode::OK, Json(json!({"ok": true, "replay": resp}))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e.to_string()})),
        ),
    }
}

async fn download_artifact(
    State(st): State<AppState>,
    Path((id, kind)): Path<(String, String)>,
) -> Response {
    let artifact = match st.prepare_download_artifact(&id, &kind) {
        Ok(a) => a,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    let (fname, body) = match artifact {
        crate::state::DownloadArtifact::File { filename, path } => {
            let Ok(file) = tokio::fs::File::open(&path).await else {
                return (StatusCode::NOT_FOUND, "artifact not found").into_response();
            };
            let stream = futures_util::stream::unfold(file, |mut f| async move {
                let mut buf = vec![0u8; 64 * 1024];
                match f.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), f))
                    }
                    Err(e) => Some((Err(e), f)),
                }
            });
            (filename, Body::from_stream(stream))
        }
        crate::state::DownloadArtifact::Bytes { filename, bytes } => (filename, Body::from(bytes)),
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{fname}\""),
        )
        .body(body)
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{is_protected_system_target, validate_tcpdump_bpf, validate_tcpdump_interface};

    #[test]
    fn validates_security_inputs() {
        assert!(is_valid_package_name("com.example.app_1"));
        assert!(!is_valid_package_name("-f"));
        assert!(!is_valid_package_name("com.example;rm -rf /"));
        assert!(!is_valid_package_name("singleword"));

        assert!(is_valid_script_name("hook_v1.js"));
        assert!(!is_valid_script_name(".hidden.js"));
        assert!(!is_valid_script_name("../evil.js"));
        assert!(!is_valid_script_name("evil.sh"));

        assert!(constant_time_eq(b"abcdef1234567890", b"abcdef1234567890"));
        assert!(!constant_time_eq(b"abcdef1234567890", b"abcdef1234567891"));
        assert!(!constant_time_eq(b"", b""));

        assert!(is_protected_system_target("system_server"));
        assert!(is_protected_system_target("com.android.systemui"));
        assert!(!is_protected_system_target("com.example.shop"));

        assert!(validate_tcpdump_interface("any").is_ok());
        assert!(validate_tcpdump_interface("wlan0").is_ok());
        assert!(validate_tcpdump_interface("-z").is_err());
        assert!(validate_tcpdump_interface("wlan0;id").is_err());

        assert!(validate_tcpdump_bpf("not (tcp port 5037 or tcp port 5555)").is_ok());
        assert!(validate_tcpdump_bpf("-z /data/local/tmp/pwn").is_err());
        assert!(validate_tcpdump_bpf("tcp -w /tmp/x").is_err());
    }
}
