use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

use fricap_analysis::{
    analyze_flow, analyze_flows, AnalysisOptions, AttributionEngine,
};
use fricap_format::{
    export_har, export_markdown, wrap_pcap_with_keylog_to_pcapng, PcapngWriter, TapReader, TapWriter,
};
use fricap_frida::{
    AgentEvent, CaptureBackend, CaptureHandle, CaptureSessionOptions, DeviceMode,
    SessionRuntimeEvent,
};
use fricap_proto::collector::now_epoch;
use fricap_proto::{
    Finding, Flow, FlowCallerStack, FlowChunk, FlowCollector, FlowState,
    FlowSummary, ParseResult, PhaseMarker, Severity, TlsMetadata,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub device_mode: DeviceMode,
    #[serde(default = "default_max_flows")]
    pub max_flows_in_memory: usize,
    #[serde(default = "default_max_sessions")]
    pub max_saved_sessions: usize,
    #[serde(default)]
    pub default_show_values: bool,
    #[serde(default)]
    pub enable_notifications: bool,
    #[serde(default)]
    pub auto_analyze_live: bool,
    #[serde(default)]
    pub pc_collab_enabled: bool,
    #[serde(default = "default_collab_port")]
    pub pc_collab_port: u16,
    #[serde(default)]
    pub pc_collab_token: String,
    #[serde(default = "default_lang")]
    pub language: String,
}

fn default_max_flows() -> usize {
    4000
}
fn default_max_sessions() -> usize {
    30
}
fn default_collab_port() -> u16 {
    8899
}
fn default_lang() -> String {
    "zh-CN".to_string()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            device_mode: DeviceMode::Local,
            max_flows_in_memory: 4000,
            max_saved_sessions: 30,
            default_show_values: false,
            enable_notifications: true,
            auto_analyze_live: true,
            pc_collab_enabled: false,
            pc_collab_port: 8899,
            pc_collab_token: Uuid::new_v4().simple().to_string(),
            language: "zh-CN".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    pub id: String,
    pub name: String,
    pub package: String,
    pub preset: String,
    pub state: String, // "running" | "stopped" | "failed"
    pub started_at: f64,
    pub ended_at: Option<f64>,
    pub flow_count: usize,
    pub key_count: usize,
    pub finding_count: usize,
    pub high_or_crit_count: usize,
    pub total_bytes: usize,
    pub detected_libraries: Vec<String>,
    pub attached_pids: Vec<u32>,
    pub phases: Vec<PhaseMarker>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub disk_bytes: u64,
    #[serde(default)]
    pub has_pcapng: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum StreamEvent {
    Status(SessionMeta),
    Flow(FlowSummary),
    Finding(Finding),
    Keylog { count: usize, preview: String },
    Library { library: String, path: String, protocol: String },
    Console { level: String, text: String },
    Phase(PhaseMarker),
    Stopped { session_id: String, reason: String },
}

pub struct ActiveCapture {
    pub meta: SessionMeta,
    #[allow(dead_code)]
    pub options: CaptureSessionOptions,
    pub collector: FlowCollector,
    pub keylogs: Vec<String>,
    pub keylog_dedup: BTreeSet<String>,
    pub keylog_writer: Option<BufWriter<File>>,
    pub findings: Vec<Finding>,
    pub findings_by_flow: BTreeMap<String, Vec<Finding>>,
    pub console_logs: Vec<(String, String)>,
    pub tap_writer: Option<TapWriter>,
    pub handle: Option<Box<dyn CaptureHandle>>,
    pub tcpdump_child: Option<std::process::Child>,
    pub session_dir: PathBuf,
    pub raw_pcap_path: Option<PathBuf>,
    pub last_notify_at: Option<Instant>,
}

pub enum DownloadArtifact {
    File { filename: String, path: PathBuf },
    Bytes { filename: String, bytes: Vec<u8> },
}

const MAX_CACHED_SESSIONS: usize = 3;

/// Core Android OS processes that must never be casually spawned or injected
/// because crashing/detaching them can trigger a system UI restart or soft reboot.
const PROTECTED_SYSTEM_PROCESSES: &[&str] = &[
    "init",
    "zygote",
    "zygote64",
    "system_server",
    "android",
    "com.android.systemui",
    "com.android.phone",
    "surfaceflinger",
    "servicemanager",
    "hwservicemanager",
    "vndservicemanager",
    "vold",
    "netd",
    "adbd",
    "lmkd",
];

#[derive(Clone)]
pub struct AppState {
    pub data_dir: PathBuf,
    pub assets_dir: PathBuf,
    pub export_dir: PathBuf,
    pub is_mock_mode: bool,
    pub settings: Arc<RwLock<AppSettings>>,
    pub attribution: Arc<AttributionEngine>,
    pub active: Arc<RwLock<Option<ActiveCapture>>>,
    pub cached_sessions: Arc<RwLock<BTreeMap<String, LoadedSession>>>,
    pub cached_session_order: Arc<RwLock<VecDeque<String>>>,
    pub events_tx: broadcast::Sender<StreamEvent>,
    pub backend: Option<Arc<dyn CaptureBackend>>,
}

pub struct LoadedSession {
    pub meta: SessionMeta,
    pub flows: Vec<Flow>,
    pub findings: Vec<Finding>,
    pub findings_by_flow: BTreeMap<String, Vec<Finding>>,
    pub keylogs: Vec<String>,
}

impl AppState {
    pub fn new(
        data_dir: PathBuf,
        assets_dir: PathBuf,
        export_dir: PathBuf,
        is_mock_mode: bool,
        backend: Option<Arc<dyn CaptureBackend>>,
    ) -> Result<Self> {
        fs::create_dir_all(data_dir.join("sessions"))?;
        fs::create_dir_all(data_dir.join("custom_scripts"))?;
        fs::create_dir_all(data_dir.join("run"))?;

        let settings_path = data_dir.join("config.json");
        let settings = if settings_path.exists() {
            fs::read_to_string(&settings_path)
                .ok()
                .and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
                .unwrap_or_default()
        } else {
            let def = AppSettings::default();
            let _ = write_private_file(&settings_path, serde_json::to_string_pretty(&def).unwrap_or_default().as_bytes());
            def
        };

        let attribution = AttributionEngine::load_from_dir(&assets_dir);
        info!(
            sdks = attribution.sdk_count(),
            trackers = attribution.tracker_count(),
            assets = %assets_dir.display(),
            "loaded attribution engine"
        );

        let (events_tx, _) = broadcast::channel(1024);

        Ok(Self {
            data_dir,
            assets_dir,
            export_dir,
            is_mock_mode,
            settings: Arc::new(RwLock::new(settings)),
            attribution: Arc::new(attribution),
            active: Arc::new(RwLock::new(None)),
            cached_sessions: Arc::new(RwLock::new(BTreeMap::new())),
            cached_session_order: Arc::new(RwLock::new(VecDeque::new())),
            events_tx,
            backend,
        })
    }

    pub fn save_settings(&self, new_settings: AppSettings) -> Result<()> {
        let path = self.data_dir.join("config.json");
        write_private_file(&path, serde_json::to_string_pretty(&new_settings)?.as_bytes())?;
        *self.settings.write() = new_settings;
        Ok(())
    }

    /// Resolves the bundled Android `tcpdump` binary without requiring symlinks
    /// inside potentially read-only module directories.
    pub fn resolve_tcpdump_binary(&self) -> Option<PathBuf> {
        let candidates = [
            self.assets_dir.join("tcpdump_arm64_android"),
            self.assets_dir
                .parent()
                .and_then(|p| p.parent())
                .map(|m| m.join("bin/tcpdump"))
                .unwrap_or_default(),
            PathBuf::from("/data/adb/modules/fricap/bin/tcpdump"),
        ];
        candidates.into_iter().find(|p| !p.as_os_str().is_empty() && p.exists())
    }

    fn cache_session_lru(&self, session_id: String, session: LoadedSession) {
        let mut map = self.cached_sessions.write();
        let mut order = self.cached_session_order.write();
        order.retain(|id| id != &session_id);
        order.push_back(session_id.clone());
        map.insert(session_id, session);
        while map.len() > MAX_CACHED_SESSIONS {
            if let Some(oldest) = order.pop_front() {
                map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn enforce_max_saved_sessions(&self) {
        let limit = self.settings.read().max_saved_sessions.max(1);
        let active_id = self.active.read().as_ref().map(|a| a.meta.id.clone());
        let sessions = self.list_sessions();
        let mut kept = 0usize;
        for s in sessions {
            if active_id.as_deref() == Some(s.id.as_str()) || s.state == "running" {
                continue;
            }
            kept += 1;
            if kept > limit {
                if let Ok(dir) = self.session_dir_safe(&s.id) {
                    let _ = fs::remove_dir_all(dir);
                    self.cached_sessions.write().remove(&s.id);
                    self.cached_session_order.write().retain(|id| id != &s.id);
                }
            }
        }
    }

    pub fn load_agent_js(&self) -> Result<String> {
        let p = self.assets_dir.join("fritap_agent.js");
        fs::read_to_string(&p).with_context(|| format!("missing agent bundle at {}", p.display()))
    }

    pub fn load_memscan_js(&self) -> Option<String> {
        fs::read_to_string(self.assets_dir.join("fritap_memscan.js")).ok()
    }

    pub fn load_default_patterns(&self) -> Option<String> {
        fs::read_to_string(self.assets_dir.join("default_patterns.json")).ok()
    }

    pub fn list_sessions(&self) -> Vec<SessionMeta> {
        let mut map: BTreeMap<String, SessionMeta> = BTreeMap::new();

        // Disk sessions
        if let Ok(entries) = fs::read_dir(self.data_dir.join("sessions")) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let meta_path = p.join("meta.json");
                if let Ok(raw) = fs::read_to_string(&meta_path) {
                    if let Ok(mut meta) = serde_json::from_str::<SessionMeta>(&raw) {
                        meta.disk_bytes = dir_size(&p);
                        meta.has_pcapng = p.join("traffic.pcapng").exists();
                        map.insert(meta.id.clone(), meta);
                    }
                }
            }
        }

        // Overlay active session
        if let Some(ref act) = *self.active.read() {
            map.insert(act.meta.id.clone(), act.meta.clone());
        }

        let mut list: Vec<SessionMeta> = map.into_values().collect();
        list.sort_by(|a, b| b.started_at.partial_cmp(&a.started_at).unwrap_or(std::cmp::Ordering::Equal));
        list
    }

    pub fn load_session(&self, session_id: &str) -> Result<LoadedSession> {
        // Active session snapshot
        if let Some(ref act) = *self.active.read() {
            if act.meta.id == session_id {
                let mut flows = act.collector.flows();
                for f in &mut flows {
                    if let Some(list) = act.findings_by_flow.get(&f.flow_id) {
                        f.finding_count = list.len();
                        f.max_severity = list.iter().map(|x| x.severity).min_by_key(Severity::rank);
                    }
                }
                return Ok(LoadedSession {
                    meta: act.meta.clone(),
                    flows,
                    findings: act.findings.clone(),
                    findings_by_flow: act.findings_by_flow.clone(),
                    keylogs: act.keylogs.clone(),
                });
            }
        }

        if let Some(cached) = self.cached_sessions.read().get(session_id) {
            return Ok(LoadedSession {
                meta: cached.meta.clone(),
                flows: cached.flows.clone(),
                findings: cached.findings.clone(),
                findings_by_flow: cached.findings_by_flow.clone(),
                keylogs: cached.keylogs.clone(),
            });
        }

        let sdir = self.session_dir_safe(session_id)?;
        let tap_path = sdir.join("capture.tap");
        let meta_path = sdir.join("meta.json");
        if !meta_path.exists() {
            return Err(anyhow!("session not found: {session_id}"));
        }
        let mut meta: SessionMeta = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
        meta.disk_bytes = dir_size(&sdir);
        meta.has_pcapng = sdir.join("traffic.pcapng").exists();

        let (mut flows, keylogs, findings_by_flow) = if tap_path.exists() {
            let reader = TapReader::open(&tap_path)?;
            let mut fbf = BTreeMap::new();
            for (k, v) in reader.findings_by_flow {
                fbf.insert(k, v);
            }
            (
                reader.flows,
                reader.keylogs.into_iter().map(|(_, l)| l).collect(),
                fbf,
            )
        } else {
            (Vec::new(), Vec::new(), BTreeMap::new())
        };

        // Re-enrich phases from phases.jsonl and attribution engine
        let phases = read_phases(&sdir.join("phases.jsonl"));
        if !phases.is_empty() {
            meta.phases = phases.clone();
        }
        for flow in &mut flows {
            self.attribution.enrich_flow(flow);
            if flow.phase.is_none() && !meta.phases.is_empty() {
                flow.phase = meta
                    .phases
                    .iter()
                    .rev()
                    .find(|p| p.t <= flow.started)
                    .map(|p| p.label.clone());
            }
        }

        // Compute findings if tap had none stored
        let findings: Vec<Finding> = if findings_by_flow.is_empty() && !flows.is_empty() {
            analyze_flows(&flows, &AnalysisOptions::default())
        } else {
            findings_by_flow.values().flatten().cloned().collect()
        };

        let mut fbf_final = findings_by_flow;
        if fbf_final.is_empty() {
            for f in &findings {
                fbf_final.entry(f.flow_id.clone()).or_default().push(f.clone());
            }
        }
        for flow in &mut flows {
            if let Some(list) = fbf_final.get(&flow.flow_id) {
                flow.finding_count = list.len();
                flow.max_severity = list.iter().map(|x| x.severity).min_by_key(Severity::rank);
            }
        }

        let loaded = LoadedSession {
            meta: meta.clone(),
            flows: flows.clone(),
            findings: findings.clone(),
            findings_by_flow: fbf_final.clone(),
            keylogs: keylogs.clone(),
        };

        self.cache_session_lru(
            session_id.to_string(),
            LoadedSession {
                meta,
                flows,
                findings,
                findings_by_flow: fbf_final,
                keylogs,
            },
        );
        Ok(loaded)
    }

    pub fn session_dir_safe(&self, session_id: &str) -> Result<PathBuf> {
        if session_id.is_empty()
            || session_id.contains("..")
            || session_id.contains('/')
            || session_id.contains('\\')
        {
            return Err(anyhow!("invalid session id"));
        }
        Ok(self.data_dir.join("sessions").join(session_id))
    }

    pub fn start_capture(&self, mut opts: CaptureSessionOptions) -> Result<SessionMeta> {
        if self.active.read().is_some() {
            return Err(anyhow!("已有正在运行的抓包会话，请先停止当前会话"));
        }

        let target_trimmed = opts.target_package.trim().to_string();
        if is_protected_system_target(&target_trimmed)
            || opts
                .also_packages
                .iter()
                .any(|p| is_protected_system_target(p.trim()))
        {
            return Err(anyhow!(
                "安全保护：禁止对系统核心进程（{}）执行抓包注入，以免引发系统界面重启或不稳定",
                target_trimmed
            ));
        }

        // Validate optional tcpdump arguments upfront before creating session artifacts
        if opts.enable_tcpdump {
            if let Some(ref iface) = opts.tcpdump_interface {
                validate_tcpdump_interface(iface)?;
            }
            if let Some(ref bpf) = opts.tcpdump_bpf {
                validate_tcpdump_bpf(bpf)?;
            }
        }

        let session_id = format!(
            "{}-{}",
            Utc::now().format("%Y%m%d-%H%M%S"),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let sdir = self.data_dir.join("sessions").join(&session_id);
        fs::create_dir_all(&sdir)?;
        set_private_dir_perms(&sdir);

        // Inject default_patterns.json when user didn't supply custom patterns and Flutter/Cronet preset is used
        if opts.agent.patterns.is_none()
            && matches!(opts.preset, fricap_frida::CapturePreset::FlutterCronetQuic)
        {
            opts.agent.patterns = self.load_default_patterns();
        }

        let started_at = now_epoch();
        let meta = SessionMeta {
            id: session_id.clone(),
            name: if opts.target_package.is_empty() {
                "capture".to_string()
            } else {
                opts.target_package.clone()
            },
            package: opts.target_package.clone(),
            preset: format!("{:?}", opts.preset).to_ascii_lowercase(),
            state: "running".to_string(),
            started_at,
            ended_at: None,
            flow_count: 0,
            key_count: 0,
            finding_count: 0,
            high_or_crit_count: 0,
            total_bytes: 0,
            detected_libraries: Vec::new(),
            attached_pids: Vec::new(),
            phases: Vec::new(),
            note: opts.note.clone(),
            error: None,
            disk_bytes: 0,
            has_pcapng: false,
        };
        fs::write(sdir.join("meta.json"), serde_json::to_string_pretty(&meta)?)?;

        let tap_writer = TapWriter::create(sdir.join("capture.tap"), &opts.target_package, started_at).ok();

        // Optional tcpdump full packet capture sidecar (with strict argument validation)
        let mut tcpdump_child = None;
        let mut raw_pcap_path = None;
        if opts.enable_tcpdump {
            let bin_to_use = self
                .resolve_tcpdump_binary()
                .unwrap_or_else(|| PathBuf::from("tcpdump"));
            let pcap_out = sdir.join("raw.pcap");
            let iface = opts.tcpdump_interface.as_deref().unwrap_or("any").trim();
            validate_tcpdump_interface(iface)?;
            let mut cmd = std::process::Command::new(bin_to_use);
            cmd.env("POSIXLY_CORRECT", "1")
                .arg("-i")
                .arg(iface)
                .arg("-s")
                .arg("0")
                .arg("-U")
                .arg("-w")
                .arg(&pcap_out);
            let bpf = opts.tcpdump_bpf.clone().unwrap_or_else(|| {
                if opts.filter_infrastructure {
                    "not (tcp port 5037 or tcp port 5555 or tcp port 27042 or tcp port 27043)".to_string()
                } else {
                    String::new()
                }
            });
            let bpf_trimmed = bpf.trim();
            if !bpf_trimmed.is_empty() {
                validate_tcpdump_bpf(bpf_trimmed)?;
                cmd.arg("--").arg(bpf_trimmed);
            }
            match cmd.spawn() {
                Ok(child) => {
                    tcpdump_child = Some(child);
                    raw_pcap_path = Some(pcap_out);
                }
                Err(e) => {
                    warn!(error = %e, "failed to launch tcpdump; continuing with plaintext hooks");
                }
            }
        }

        // Load user custom pre-hook scripts
        let mut custom_scripts_js = Vec::new();
        for name in &opts.custom_scripts {
            if !name.contains("..") && !name.contains('/') && !name.contains('\\') {
                let p = self.data_dir.join("custom_scripts").join(name);
                if let Ok(src) = fs::read_to_string(&p) {
                    custom_scripts_js.push((name.clone(), src));
                }
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<SessionRuntimeEvent>();
        let handle = if let Some(ref backend) = self.backend {
            let agent_js = self.load_agent_js()?;
            let memscan_js = if opts.enable_memscan {
                self.load_memscan_js()
            } else {
                None
            };
            Some(backend.start(opts.clone(), agent_js, memscan_js, custom_scripts_js, tx)?)
        } else {
            None
        };

        let max_flows = self.settings.read().max_flows_in_memory;
        let mut collector = FlowCollector::with_max_flows(max_flows);
        collector.package_name = opts.target_package.clone();

        let keylog_writer = create_private_append_file(&sdir.join("keys.log"))
            .ok()
            .map(|f| BufWriter::with_capacity(16 * 1024, f));

        *self.active.write() = Some(ActiveCapture {
            meta: meta.clone(),
            options: opts,
            collector,
            keylogs: Vec::new(),
            keylog_dedup: BTreeSet::new(),
            keylog_writer,
            findings: Vec::new(),
            findings_by_flow: BTreeMap::new(),
            console_logs: Vec::new(),
            tap_writer,
            handle,
            tcpdump_child,
            session_dir: sdir,
            raw_pcap_path,
            last_notify_at: None,
        });

        let state = self.clone();
        if self.backend.is_some() {
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    state.process_runtime_event(ev);
                }
            });
        } else if self.is_mock_mode {
            // Populate simulated live traffic in PC dev-server mode
            tokio::spawn(async move {
                let samples = build_demo_flows(&state.attribution);
                for (i, flow) in samples.into_iter().enumerate() {
                    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
                    if state.active.read().is_none() {
                        break;
                    }
                    state.ingest_demo_flow(flow, i);
                }
            });
        }

        let _ = self.events_tx.send(StreamEvent::Status(meta.clone()));
        self.update_android_notification(&meta);
        Ok(meta)
    }

    fn process_runtime_event(&self, ev: SessionRuntimeEvent) {
        let mut notify_meta = None;
        let mut stop_reason = None;
        {
            let mut guard = self.active.write();
            let Some(ref mut act) = *guard else {
                return;
            };
            let live_analyze = self.settings.read().auto_analyze_live;

            match ev {
                SessionRuntimeEvent::ProcessAttached { pid, .. } => {
                    if !act.meta.attached_pids.contains(&pid) {
                        act.meta.attached_pids.push(pid);
                    }
                    let _ = self.events_tx.send(StreamEvent::Status(act.meta.clone()));
                }
                SessionRuntimeEvent::ProcessSpawned { pid, .. } => {
                    act.collector.pid = Some(pid);
                }
                SessionRuntimeEvent::ProcessDetached { pid, reason } => {
                    act.meta.attached_pids.retain(|&p| p != pid);
                    let _ = self.events_tx.send(StreamEvent::Console {
                        level: "warn".into(),
                        text: format!("PID {pid} detached ({reason})"),
                    });
                }
                SessionRuntimeEvent::Agent(wrapper) => match wrapper.0 {
                    AgentEvent::Keylog { line, .. } => {
                        if !line.is_empty() && act.keylog_dedup.insert(line.clone()) {
                            let ts = now_epoch();
                            act.keylogs.push(line.clone());
                            act.meta.key_count = act.keylogs.len();
                            if let Some(ref mut tw) = act.tap_writer {
                                let _ = tw.write_keylog(&line, ts);
                            }
                            if let Some(ref mut kw) = act.keylog_writer {
                                let _ = writeln!(kw, "{line}");
                            }
                            let preview: String = line.chars().take(48).collect();
                            let _ = self.events_tx.send(StreamEvent::Keylog {
                                count: act.keylogs.len(),
                                preview,
                            });
                            if act
                                .last_notify_at
                                .map(|t| t.elapsed() >= Duration::from_secs(2))
                                .unwrap_or(true)
                            {
                                act.last_notify_at = Some(Instant::now());
                                notify_meta = Some(act.meta.clone());
                            }
                        }
                    }
                    AgentEvent::Datalog(dl) => {
                        let updated_ids = act.collector.ingest_datalog(dl);
                        for fid in updated_ids {
                            if let Some(flow) = act.collector.get_flow_mut(&fid) {
                                self.attribution.enrich_flow(flow);
                                if live_analyze
                                    && !act.findings_by_flow.contains_key(&fid)
                                    && flow.state == FlowState::Complete
                                {
                                    let fnd = analyze_flow(flow, &AnalysisOptions::default());
                                    if !fnd.is_empty() {
                                        flow.finding_count = fnd.len();
                                        flow.max_severity = fnd.iter().map(|x| x.severity).min_by_key(Severity::rank);
                                        for f in &fnd {
                                            if f.severity.rank() <= 1 {
                                                act.meta.high_or_crit_count += 1;
                                            }
                                            let _ = self.events_tx.send(StreamEvent::Finding(f.clone()));
                                        }
                                        act.meta.finding_count += fnd.len();
                                        act.findings.extend(fnd.clone());
                                        act.findings_by_flow.insert(fid.clone(), fnd);
                                    }
                                }
                                let _ = self.events_tx.send(StreamEvent::Flow(flow.to_summary(None)));
                            }
                        }
                        act.meta.flow_count = act.collector.flow_count();
                        // O(1) incremental byte total — avoids cloning all flows on every packet
                        act.meta.total_bytes = act.collector.total_bytes();
                        if act
                            .last_notify_at
                            .map(|t| t.elapsed() >= Duration::from_secs(2))
                            .unwrap_or(true)
                        {
                            act.last_notify_at = Some(Instant::now());
                            notify_meta = Some(act.meta.clone());
                        }
                    }
                    AgentEvent::Lifecycle(lc) => {
                        let completed = act.collector.ingest_lifecycle(lc);
                        for mut flow in completed {
                            self.attribution.enrich_flow(&mut flow);
                            if live_analyze && !act.findings_by_flow.contains_key(&flow.flow_id) {
                                let fnd = analyze_flow(&flow, &AnalysisOptions::default());
                                if !fnd.is_empty() {
                                    flow.finding_count = fnd.len();
                                    flow.max_severity = fnd.iter().map(|x| x.severity).min_by_key(Severity::rank);
                                    for f in &fnd {
                                        if f.severity.rank() <= 1 {
                                            act.meta.high_or_crit_count += 1;
                                        }
                                        let _ = self.events_tx.send(StreamEvent::Finding(f.clone()));
                                    }
                                    act.meta.finding_count += fnd.len();
                                    act.findings.extend(fnd.clone());
                                    act.findings_by_flow.insert(flow.flow_id.clone(), fnd);
                                }
                            }
                            let _ = self.events_tx.send(StreamEvent::Flow(flow.to_summary(None)));
                        }
                    }
                    AgentEvent::CallerStack(cs) => {
                        act.collector.ingest_caller_stack(cs);
                    }
                    AgentEvent::RequestContext(rc) => {
                        if let Some(rec) = act.collector.ingest_request_context(rc) {
                            if let Some(ref mut tw) = act.tap_writer {
                                let _ = tw.write_request_context(&rec);
                            }
                        }
                    }
                    AgentEvent::LibraryDetected {
                        protocol,
                        library,
                        path,
                        ..
                    } => {
                        if !library.is_empty() && !act.meta.detected_libraries.contains(&library) {
                            act.meta.detected_libraries.push(library.clone());
                        }
                        let _ = self.events_tx.send(StreamEvent::Library {
                            library,
                            path,
                            protocol,
                        });
                    }
                    AgentEvent::Console { level, text } => {
                        if act.console_logs.len() < 500 {
                            act.console_logs.push((level.clone(), text.clone()));
                        }
                        let _ = self.events_tx.send(StreamEvent::Console { level, text });
                    }
                    AgentEvent::ScriptError { description, stack } => {
                        let msg = if stack.is_empty() {
                            description
                        } else {
                            format!("{description}\n{stack}")
                        };
                        let _ = self.events_tx.send(StreamEvent::Console {
                            level: "error".into(),
                            text: msg,
                        });
                    }
                    _ => {}
                },
                SessionRuntimeEvent::StateNotice { message } => {
                    let _ = self.events_tx.send(StreamEvent::Console {
                        level: "info".into(),
                        text: message,
                    });
                }
                SessionRuntimeEvent::Stopped { reason } => {
                    stop_reason = Some(reason);
                }
                SessionRuntimeEvent::Failed { error } => {
                    act.meta.state = "failed".to_string();
                    act.meta.error = Some(error.clone());
                    let _ = self.events_tx.send(StreamEvent::Console {
                        level: "error".into(),
                        text: error,
                    });
                    stop_reason = Some("error".to_string());
                }
            }
        }

        if let Some(m) = notify_meta {
            self.update_android_notification(&m);
        }
        if let Some(reason) = stop_reason {
            let _ = self.finalize_active(&reason);
        }
    }

    pub fn stop_capture(&self) -> Result<SessionMeta> {
        // Extract handle before dropping lock so blocking join never deadlocks message callbacks.
        let handle = {
            let mut guard = self.active.write();
            guard.as_mut().and_then(|a| a.handle.take())
        };
        if let Some(h) = handle {
            let _ = h.stop();
        }
        self.finalize_active("stopped")
    }

    fn finalize_active(&self, reason: &str) -> Result<SessionMeta> {
        let opt = self.active.write().take();
        let Some(mut act) = opt else {
            return Err(anyhow!("当前没有正在运行的抓包会话"));
        };

        if let Some(mut child) = act.tcpdump_child.take() {
            #[cfg(unix)]
            unsafe {
                libc::kill(child.id() as i32, libc::SIGINT);
            }
            #[cfg(not(unix))]
            let _ = child.kill();
            let _ = child.wait();
        }

        if let Some(ref mut kw) = act.keylog_writer {
            let _ = kw.flush();
        }
        act.keylog_writer = None;

        act.collector.finalize_all();
        let mut flows = act.collector.flows();
        for f in &mut flows {
            self.attribution.enrich_flow(f);
        }

        // Only analyze flows that were not already scanned live (avoids redundant double scanning)
        let mut fbf = std::mem::take(&mut act.findings_by_flow);
        let opts = AnalysisOptions::default();
        for flow in &flows {
            if !fbf.contains_key(&flow.flow_id) {
                let fnd = analyze_flow(flow, &opts);
                if !fnd.is_empty() {
                    fbf.insert(flow.flow_id.clone(), fnd);
                }
            }
        }
        let mut all_findings: Vec<Finding> = fbf.values().flatten().cloned().collect();
        all_findings.sort_by_key(|f| f.severity.rank());
        for flow in &mut flows {
            if let Some(list) = fbf.get(&flow.flow_id) {
                flow.finding_count = list.len();
                flow.max_severity = list.iter().map(|x| x.severity).min_by_key(Severity::rank);
            }
        }

        // Persist `.tap` v1
        if let Some(mut tw) = act.tap_writer.take() {
            for flow in &flows {
                let _ = tw.write_flow(flow);
                if let Some(fl) = fbf.get(&flow.flow_id) {
                    let _ = tw.write_findings(&flow.flow_id, fl);
                }
            }
            let _ = tw.finish();
        }

        // Produce self-decrypting `.pcapng` with embedded DSB (TLS Key Log)
        let pcapng_out = act.session_dir.join("traffic.pcapng");
        let keylog_bytes = fs::read(act.session_dir.join("keys.log")).unwrap_or_default();
        let wrote_pcapng = if let Some(ref raw_pcap) = act.raw_pcap_path {
            if raw_pcap.exists() {
                wrap_pcap_with_keylog_to_pcapng(raw_pcap, &keylog_bytes, &pcapng_out).is_ok()
            } else {
                false
            }
        } else if !flows.is_empty() {
            if let Ok(mut pw) = PcapngWriter::create_synthetic(&pcapng_out) {
                let _ = pw.write_keylog_dsb(&act.keylogs);
                for flow in &flows {
                    let _ = pw.write_flow_plaintext(flow);
                }
                let _ = pw.flush();
                true
            } else {
                false
            }
        } else {
            false
        };

        act.meta.ended_at = Some(now_epoch());
        if act.meta.state == "running" {
            act.meta.state = if reason == "error" {
                "failed".to_string()
            } else {
                "stopped".to_string()
            };
        }
        act.meta.flow_count = flows.len();
        act.meta.key_count = act.keylogs.len();
        act.meta.finding_count = all_findings.len();
        act.meta.high_or_crit_count = all_findings.iter().filter(|f| f.severity.rank() <= 1).count();
        act.meta.total_bytes = flows.iter().map(Flow::total_bytes).sum();
        act.meta.has_pcapng = wrote_pcapng;
        act.meta.disk_bytes = dir_size(&act.session_dir);

        let _ = fs::write(
            act.session_dir.join("meta.json"),
            serde_json::to_string_pretty(&act.meta).unwrap_or_default(),
        );
        let _ = fs::write(
            act.session_dir.join("findings.json"),
            serde_json::to_string_pretty(&all_findings).unwrap_or_default(),
        );

        let final_meta = act.meta.clone();
        self.cache_session_lru(
            final_meta.id.clone(),
            LoadedSession {
                meta: final_meta.clone(),
                flows,
                findings: all_findings,
                findings_by_flow: fbf,
                keylogs: act.keylogs,
            },
        );
        self.enforce_max_saved_sessions();
        let _ = self.events_tx.send(StreamEvent::Stopped {
            session_id: final_meta.id.clone(),
            reason: reason.to_string(),
        });
        self.clear_android_notification();
        Ok(final_meta)
    }

    pub fn mark_phase(&self, label: &str) -> Result<PhaseMarker> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("阶段标签不能为空"));
        }
        let mut guard = self.active.write();
        let Some(ref mut act) = *guard else {
            return Err(anyhow!("当前没有正在运行的抓包会话"));
        };
        let t = now_epoch();
        let marker = PhaseMarker {
            t,
            at: Utc::now().to_rfc3339(),
            t_rel: (t - act.meta.started_at).max(0.0),
            label: trimmed.to_string(),
        };
        act.collector.set_phase(Some(trimmed.to_string()));
        act.meta.phases.push(marker.clone());
        let line = serde_json::to_string(&marker)?;
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(act.session_dir.join("phases.jsonl"))
            .and_then(|mut f| {
                use std::io::Write;
                writeln!(f, "{line}")
            });
        let _ = self.events_tx.send(StreamEvent::Phase(marker.clone()));
        Ok(marker)
    }

    /// Prepares an artifact for HTTP streaming download without duplicating files into
    /// shared `/sdcard/Download/friCap/` storage.
    pub fn prepare_download_artifact(&self, session_id: &str, format: &str) -> Result<DownloadArtifact> {
        let sdir = self.session_dir_safe(session_id)?;
        match format {
            "tap" => {
                let src = sdir.join("capture.tap");
                if !src.exists() {
                    return Err(anyhow!("capture.tap not found"));
                }
                Ok(DownloadArtifact::File {
                    filename: format!("{session_id}.tap"),
                    path: src,
                })
            }
            "pcapng" => {
                let src = sdir.join("traffic.pcapng");
                if !src.exists() {
                    let loaded = self.load_session(session_id)?;
                    let mut pw = PcapngWriter::create_synthetic(&src)?;
                    pw.write_keylog_dsb(&loaded.keylogs)?;
                    for flow in &loaded.flows {
                        pw.write_flow_plaintext(flow)?;
                    }
                    pw.flush()?;
                }
                Ok(DownloadArtifact::File {
                    filename: format!("{session_id}.pcapng"),
                    path: src,
                })
            }
            "har" => {
                let loaded = self.load_session(session_id)?;
                let json = export_har(&loaded.flows, true)?;
                Ok(DownloadArtifact::Bytes {
                    filename: format!("{session_id}.har"),
                    bytes: json.into_bytes(),
                })
            }
            "keylog" | "keys" => {
                let loaded = self.load_session(session_id)?;
                Ok(DownloadArtifact::Bytes {
                    filename: format!("{session_id}-keys.log"),
                    bytes: loaded.keylogs.join("\n").into_bytes(),
                })
            }
            "md" | "markdown" => {
                let loaded = self.load_session(session_id)?;
                let md = export_markdown(&loaded.meta.package, &loaded.flows, &loaded.findings);
                Ok(DownloadArtifact::Bytes {
                    filename: format!("{session_id}-report.md"),
                    bytes: md.into_bytes(),
                })
            }
            other => Err(anyhow!("不支持的下载格式: {other}")),
        }
    }

    pub fn export_session(&self, session_id: &str, format: &str, include_bodies: bool) -> Result<PathBuf> {
        let loaded = self.load_session(session_id)?;
        let sdir = self.session_dir_safe(session_id)?;
        let dest_dir = self.export_dir.join(session_id);
        fs::create_dir_all(&dest_dir)?;

        let out_path = match format {
            "tap" => {
                let src = sdir.join("capture.tap");
                let dst = dest_dir.join(format!("{session_id}.tap"));
                fs::copy(&src, &dst).context("capture.tap not found")?;
                dst
            }
            "pcapng" => {
                let dst = dest_dir.join(format!("{session_id}.pcapng"));
                let src = sdir.join("traffic.pcapng");
                if src.exists() {
                    fs::copy(&src, &dst)?;
                } else {
                    let mut pw = PcapngWriter::create_synthetic(&dst)?;
                    pw.write_keylog_dsb(&loaded.keylogs)?;
                    for flow in &loaded.flows {
                        pw.write_flow_plaintext(flow)?;
                    }
                    pw.flush()?;
                }
                dst
            }
            "har" => {
                let dst = dest_dir.join(format!("{session_id}.har"));
                let json = export_har(&loaded.flows, include_bodies)?;
                fs::write(&dst, json)?;
                dst
            }
            "keylog" | "keys" => {
                let dst = dest_dir.join("keys.log");
                fs::write(&dst, loaded.keylogs.join("\n"))?;
                dst
            }
            "md" | "markdown" => {
                let dst = dest_dir.join(format!("{session_id}-report.md"));
                let md = export_markdown(&loaded.meta.package, &loaded.flows, &loaded.findings);
                fs::write(&dst, md)?;
                dst
            }
            other => return Err(anyhow!("不支持的导出格式: {other}")),
        };
        Ok(out_path)
    }

    pub fn seed_demo_session_if_empty(&self) {
        if !self.is_mock_mode || !self.list_sessions().is_empty() {
            return;
        }
        let sid = "demo-20261229-preview";
        let sdir = self.data_dir.join("sessions").join(sid);
        let _ = fs::create_dir_all(&sdir);
        let mut flows = build_demo_flows(&self.attribution);
        let findings = analyze_flows(&flows, &AnalysisOptions::default());
        let mut fbf: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
        for f in &findings {
            fbf.entry(f.flow_id.clone()).or_default().push(f.clone());
        }
        for flow in &mut flows {
            if let Some(list) = fbf.get(&flow.flow_id) {
                flow.finding_count = list.len();
                flow.max_severity = list.iter().map(|x| x.severity).min_by_key(Severity::rank);
            }
        }
        let keylogs = vec![
            "CLIENT_RANDOM 4f9c2a1b8e7d6c5a4f9c2a1b8e7d6c5a4f9c2a1b8e7d6c5a4f9c2a1b8e7d6c5a 0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b".to_string(),
        ];
        if let Ok(mut tw) = TapWriter::create(sdir.join("capture.tap"), "com.example.shop", flows[0].started) {
            for kl in &keylogs {
                let _ = tw.write_keylog(kl, flows[0].started);
            }
            for flow in &flows {
                let _ = tw.write_flow(flow);
                if let Some(fl) = fbf.get(&flow.flow_id) {
                    let _ = tw.write_findings(&flow.flow_id, fl);
                }
            }
            let _ = tw.finish();
        }
        let _ = fs::write(sdir.join("keys.log"), keylogs.join("\n"));
        if let Ok(mut pw) = PcapngWriter::create_synthetic(sdir.join("traffic.pcapng")) {
            let _ = pw.write_keylog_dsb(&keylogs);
            for flow in &flows {
                let _ = pw.write_flow_plaintext(flow);
            }
            let _ = pw.flush();
        }
        let phases = vec![
            PhaseMarker {
                t: flows[0].started - 0.1,
                at: Utc::now().to_rfc3339(),
                t_rel: 0.0,
                label: "cold-start".to_string(),
            },
            PhaseMarker {
                t: flows[2].started - 0.1,
                at: Utc::now().to_rfc3339(),
                t_rel: 2.0,
                label: "login".to_string(),
            },
        ];
        let phases_txt: String = phases
            .iter()
            .filter_map(|p| serde_json::to_string(p).ok())
            .collect::<Vec<_>>()
            .join("\n");
        let _ = fs::write(sdir.join("phases.jsonl"), phases_txt);

        let meta = SessionMeta {
            id: sid.to_string(),
            name: "示例商城 App 抓包回放".to_string(),
            package: "com.example.shop".to_string(),
            preset: "fluttercronetquic".to_string(),
            state: "stopped".to_string(),
            started_at: flows[0].started,
            ended_at: Some(flows.last().unwrap().ended),
            flow_count: flows.len(),
            key_count: keylogs.len(),
            finding_count: findings.len(),
            high_or_crit_count: findings.iter().filter(|f| f.severity.rank() <= 1).count(),
            total_bytes: flows.iter().map(Flow::total_bytes).sum(),
            detected_libraries: vec!["libflutter.so".into(), "libcronet.128.so".into(), "libconscrypt_jni.so".into()],
            attached_pids: vec![18432],
            phases,
            note: "预置离线示例会话（含 HTTP/2、gRPC Protobuf、WebSocket、JWT/API Key 告警及 Tracker 归因）".to_string(),
            error: None,
            disk_bytes: dir_size(&sdir),
            has_pcapng: true,
        };
        let _ = fs::write(sdir.join("meta.json"), serde_json::to_string_pretty(&meta).unwrap());
    }

    fn ingest_demo_flow(&self, mut flow: Flow, idx: usize) {
        let mut guard = self.active.write();
        let Some(ref mut act) = *guard else {
            return;
        };
        let fnd = analyze_flow(&flow, &AnalysisOptions::default());
        if !fnd.is_empty() {
            flow.finding_count = fnd.len();
            flow.max_severity = fnd.iter().map(|x| x.severity).min_by_key(Severity::rank);
            for f in &fnd {
                if f.severity.rank() <= 1 {
                    act.meta.high_or_crit_count += 1;
                }
                let _ = self.events_tx.send(StreamEvent::Finding(f.clone()));
            }
            act.meta.finding_count += fnd.len();
            act.findings.extend(fnd.clone());
            act.findings_by_flow.insert(flow.flow_id.clone(), fnd);
        }
        if idx == 0 {
            act.meta.detected_libraries = vec!["libflutter.so".into(), "libconscrypt_jni.so".into()];
            act.keylogs.push("CLIENT_RANDOM deadbeefcafebabe0011223344556677 8899aabbccddeeff0011223344556677".into());
            act.meta.key_count = 1;
        }
        act.meta.flow_count += 1;
        act.meta.total_bytes += flow.total_bytes();
        let _ = self.events_tx.send(StreamEvent::Flow(flow.to_summary(Some(format!("f{}", idx + 1)))));
        let _ = self.events_tx.send(StreamEvent::Status(act.meta.clone()));
    }

    fn update_android_notification(&self, meta: &SessionMeta) {
        if !cfg!(target_os = "android") || !self.settings.read().enable_notifications {
            return;
        }
        let body = format!(
            "{} | {} Flows · {} Keys · {} 高危",
            meta.package, meta.flow_count, meta.key_count, meta.high_or_crit_count
        );
        // Spawn on a short-lived thread and call `.status()` so the child is always reaped (no zombies).
        std::thread::spawn(move || {
            let _ = std::process::Command::new("cmd")
                .args([
                    "notification",
                    "post",
                    "-S",
                    "bigtext",
                    "-t",
                    "friCap 正在抓包",
                    "fricap_live",
                    &body,
                ])
                .status();
        });
    }

    fn clear_android_notification(&self) {
        if !cfg!(target_os = "android") {
            return;
        }
        std::thread::spawn(|| {
            let _ = std::process::Command::new("cmd")
                .args(["notification", "cancel", "fricap_live"])
                .status();
        });
    }
}

pub fn is_protected_system_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    PROTECTED_SYSTEM_PROCESSES.contains(&lower.as_str())
}

pub fn validate_tcpdump_interface(iface: &str) -> Result<()> {
    let s = iface.trim();
    if s.is_empty()
        || s.len() > 32
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(anyhow!("无效的网络接口名（仅允许字母/数字/_.:- 且不可由 - 开头）"));
    }
    Ok(())
}

pub fn validate_tcpdump_bpf(bpf: &str) -> Result<()> {
    let s = bpf.trim();
    if s.len() > 512
        || s.starts_with('-')
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        || s.split_whitespace().any(|tok| tok.starts_with('-'))
    {
        return Err(anyhow!("无效的 BPF 过滤表达式（禁止包含以 - 开头的参数或控制字符）"));
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn create_private_append_file(path: &Path) -> Result<File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn set_private_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn dir_size(path: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                sum += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    sum
}

fn read_phases(path: &Path) -> Vec<PhaseMarker> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<PhaseMarker>(l).ok())
        .collect()
}

pub fn build_demo_flows(attr: &AttributionEngine) -> Vec<Flow> {
    let base = now_epoch() - 12.0;
    let mut f1 = Flow {
        flow_id: "demo-f1".into(),
        connection_id: "c1".into(),
        src_addr: "10.0.2.16".into(),
        src_port: 51420,
        dst_addr: "203.0.113.10".into(),
        dst_port: 443,
        state: FlowState::Complete,
        started: base,
        ended: base + 0.14,
        transport: "tls".into(),
        detected_protocol: "HTTP/2".into(),
        package_name: "com.example.shop".into(),
        phase: Some("cold-start".into()),
        tls: Some(TlsMetadata {
            library: "libconscrypt_jni.so".into(),
            sni: "api.shop-demo.example".into(),
            alpn: "h2".into(),
            ..Default::default()
        }),
        chunks: vec![FlowChunk {
            direction: "write".into(),
            timestamp: base,
            function: "SSL_write".into(),
            stream_id: Some(1),
            data: Bytes::from_static(br#"{"region":"cn","appVersion":"4.2.1"}"#),
        }],
        request: Some(ParseResult {
            protocol: "HTTP/2".into(),
            method: "GET".into(),
            url: "https://api.shop-demo.example/v2/home/feed?page=1".into(),
            host: "api.shop-demo.example".into(),
            headers: BTreeMap::from([
                ("user-agent".into(), "ShopApp/4.2.1 Android/15".into()),
                ("accept".into(), "application/json".into()),
            ]),
            is_request: true,
            is_complete: true,
            ..Default::default()
        }),
        response: Some(ParseResult {
            protocol: "HTTP/2".into(),
            status_code: 200,
            status_text: "OK".into(),
            content_type: "application/json".into(),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Bytes::from_static(br#"{"code":0,"items":[{"id":101,"title":"Rust in Action"},{"id":102,"title":"KernelSU Guide"}]}"#),
            body_size: 92,
            is_complete: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut f2 = Flow {
        flow_id: "demo-f2".into(),
        connection_id: "c2".into(),
        src_addr: "10.0.2.16".into(),
        src_port: 51422,
        dst_addr: "198.51.100.22".into(),
        dst_port: 443,
        state: FlowState::Complete,
        started: base + 0.6,
        ended: base + 0.72,
        transport: "quic".into(),
        detected_protocol: "HTTP/3".into(),
        package_name: "com.example.shop".into(),
        phase: Some("cold-start".into()),
        caller_stack: Some(FlowCallerStack {
            transport_module: "libcronet.128.so".into(),
            thread_name: "OkHttp Dispatcher".into(),
            java_frames: vec!["com.appsflyer.internal.AFa1b.report".into()],
            ..Default::default()
        }),
        chunks: vec![FlowChunk {
            direction: "write".into(),
            timestamp: base + 0.6,
            function: "QuicSpdyStream_WriteOrBufferBody".into(),
            stream_id: Some(3),
            data: Bytes::from_static(br#"{"imei":"490154203237518","android_id":"9774d56d682e549c","lat":39.9042,"lon":116.4074}"#),
        }],
        request: Some(ParseResult {
            protocol: "HTTP/3".into(),
            method: "POST".into(),
            url: "https://analytics.tiktok.com/api/v2/track".into(),
            host: "analytics.tiktok.com".into(),
            content_type: "application/json".into(),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Bytes::from_static(br#"{"imei":"490154203237518","android_id":"9774d56d682e549c","lat":39.9042,"lon":116.4074}"#),
            body_size: 89,
            is_request: true,
            is_complete: true,
            ..Default::default()
        }),
        response: Some(ParseResult {
            protocol: "HTTP/3".into(),
            status_code: 204,
            content_type: "".into(),
            is_complete: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut f3 = Flow {
        flow_id: "demo-f3".into(),
        connection_id: "c3".into(),
        src_addr: "10.0.2.16".into(),
        src_port: 51430,
        dst_addr: "203.0.113.10".into(),
        dst_port: 443,
        state: FlowState::Complete,
        started: base + 2.3,
        ended: base + 2.55,
        transport: "tls".into(),
        detected_protocol: "HTTP/2".into(),
        package_name: "com.example.shop".into(),
        phase: Some("login".into()),
        tls: Some(TlsMetadata {
            library: "libflutter.so".into(),
            sni: "api.shop-demo.example".into(),
            alpn: "h2".into(),
            ..Default::default()
        }),
        chunks: vec![FlowChunk {
            direction: "write".into(),
            timestamp: base + 2.3,
            function: "SSL_write".into(),
            stream_id: Some(1),
            data: Bytes::from_static(br#"{"email":"alice@example.com","password":"demoPassword#1"}"#),
        }],
        request: Some(ParseResult {
            protocol: "HTTP/2".into(),
            method: "POST".into(),
            url: "https://api.shop-demo.example/v2/auth/login".into(),
            host: "api.shop-demo.example".into(),
            content_type: "application/json".into(),
            headers: BTreeMap::from([
                ("content-type".into(), "application/json".into()),
                ("authorization".into(), "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1XzEwMSJ9.sigdemo".into()),
            ]),
            body: Bytes::from_static(br#"{"email":"alice@example.com","password":"demoPassword#1"}"#),
            body_size: 57,
            is_request: true,
            is_complete: true,
            ..Default::default()
        }),
        response: Some(ParseResult {
            protocol: "HTTP/2".into(),
            status_code: 200,
            content_type: "application/json".into(),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Bytes::from_static(br#"{"access_token":"ghp_DemoTokenValue1234567890abcdefghijklmn","uid":101}"#),
            body_size: 72,
            is_complete: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    // gRPC + Protobuf sample
    let pb = b"\x0a\x0balice_order\x10\x9c\x03\x1a\x0c\x08\x01\x12\x08pay_done";
    let mut grpc_body = vec![0u8, 0, 0, 0, pb.len() as u8];
    grpc_body.extend_from_slice(pb);
    let mut f4 = Flow {
        flow_id: "demo-f4".into(),
        connection_id: "c4".into(),
        src_addr: "10.0.2.16".into(),
        src_port: 51435,
        dst_addr: "203.0.113.15".into(),
        dst_port: 443,
        state: FlowState::Complete,
        started: base + 3.1,
        ended: base + 3.22,
        transport: "tls".into(),
        detected_protocol: "gRPC".into(),
        package_name: "com.example.shop".into(),
        phase: Some("login".into()),
        chunks: vec![FlowChunk {
            direction: "write".into(),
            timestamp: base + 3.1,
            function: "SSL_write".into(),
            stream_id: Some(5),
            data: Bytes::from(grpc_body.clone()),
        }],
        request: Some(ParseResult {
            protocol: "gRPC".into(),
            method: "POST".into(),
            url: "https://grpc.shop-demo.example/shop.OrderService/SyncOrders".into(),
            host: "grpc.shop-demo.example".into(),
            content_type: "application/grpc".into(),
            headers: BTreeMap::from([("content-type".into(), "application/grpc".into())]),
            body: Bytes::from(grpc_body),
            body_size: 5 + pb.len(),
            is_request: true,
            is_complete: true,
            ..Default::default()
        }),
        response: Some(ParseResult {
            protocol: "gRPC".into(),
            status_code: 200,
            content_type: "application/grpc".into(),
            is_complete: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    for f in [&mut f1, &mut f2, &mut f3, &mut f4] {
        attr.enrich_flow(f);
    }
    vec![f1, f2, f3, f4]
}
