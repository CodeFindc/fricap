use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DeviceMode {
    /// Local root injection via `FRIDA_DEVICE_TYPE_LOCAL` — no frida-server daemon or TCP port 27042.
    Local,
    /// Connect to an external frida-server / Florida / hluda daemon.
    Remote {
        address: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },
    /// Zero-injection kernel eBPF uprobe capture powered by `gojue/ecapture`
    /// (no ptrace, no Frida agent/memfd, immune to anti-Frida packers).
    Ebpf {
        /// Optional network interface override (e.g. `tun0`, `wlan0`); auto-detected if omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
        /// `"pcapng"` (5-tuple + keylog + decrypted TLS stream) or `"hook"` (direct SSL_read/write).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text_source: Option<String>,
        /// Optional libssl.so path override; defaults to `/apex/com.android.conscrypt/lib64/libssl.so`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        libssl: Option<String>,
    },
}

impl Default for DeviceMode {
    fn default() -> Self {
        Self::Ebpf {
            interface: None,
            text_source: Some("pcapng".to_string()),
            libssl: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum QuicCaptureMode {
    #[default]
    Stream,
    AppApi,
}

impl QuicCaptureMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::AppApi => "app-api",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CapturePreset {
    /// Standard TLS plaintext + keylog + Java request context attribution.
    #[default]
    Standard,
    /// Enhanced hooks for Flutter, Cronet, BoringSSL patterns, QUIC/HTTP3 & defaultFD fallback.
    FlutterCronetQuic,
    /// Full packet capture via tcpdump + keylog -> self-decrypting PCAPNG with DSB.
    FullPcapng,
    /// Minimal symbol-only mode compatible with PairIP/anti-tamper protected apps.
    PairipSafe,
    /// Custom user-edited config_batch parameters.
    Custom,
}

/// Complete `friTap` ABI v2/v3 `config_batch` payload (23+ fields).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offsets: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patterns: Option<String>,
    #[serde(default)]
    pub socket_tracing: bool,
    #[serde(default)]
    pub default_fd: bool,
    #[serde(default = "default_true")]
    pub pcap_enabled: bool,
    #[serde(default = "default_true")]
    pub keylog_enabled: bool,
    #[serde(default)]
    pub experimental: bool,
    #[serde(default = "default_protocol")]
    pub protocol_select: String,
    #[serde(default)]
    pub install_lsass_hook: bool,
    #[serde(default)]
    pub use_modern: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_scan: Option<Value>,
    #[serde(default)]
    pub library_scan_enabled: bool,
    #[serde(default = "default_true")]
    pub ohttp_enabled: bool,
    #[serde(default)]
    pub quic_capture_mode: QuicCaptureMode,
    #[serde(default)]
    pub quic_only: bool,
    #[serde(default = "default_auto")]
    pub quic_egress_headers_layer: String,
    #[serde(default)]
    pub debug_output: bool,
    #[serde(default)]
    pub no_loader_hook: bool,
    #[serde(default)]
    pub spawned: bool,
    #[serde(default)]
    pub lean_wine: bool,
    #[serde(default)]
    pub stealth_loader: bool,
    #[serde(default)]
    pub pairip_safe: bool,
    #[serde(default)]
    pub probe: bool,
    #[serde(default)]
    pub force_anchor_locator: bool,
    #[serde(default = "default_true")]
    pub attribute_sdk: bool,
    #[serde(default)]
    pub full_capture: bool,
    #[serde(default)]
    pub anti_root: bool,
    #[serde(default)]
    pub extensions: Map<String, Value>,
    #[serde(default)]
    pub learned_plaintext: Map<String, Value>,
}

fn default_true() -> bool {
    true
}

fn default_protocol() -> String {
    "tls".to_string()
}

fn default_auto() -> String {
    "auto".to_string()
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self::from_preset(CapturePreset::Standard)
    }
}

impl AgentConfig {
    pub fn from_preset(preset: CapturePreset) -> Self {
        let base = Self {
            offsets: None,
            patterns: None,
            socket_tracing: false,
            default_fd: false,
            pcap_enabled: true,
            keylog_enabled: true,
            experimental: false,
            protocol_select: "tls".to_string(),
            install_lsass_hook: false,
            use_modern: false,
            library_scan: None,
            library_scan_enabled: false,
            ohttp_enabled: true,
            quic_capture_mode: QuicCaptureMode::Stream,
            quic_only: false,
            quic_egress_headers_layer: "auto".to_string(),
            debug_output: false,
            no_loader_hook: false,
            spawned: false,
            lean_wine: false,
            stealth_loader: false,
            pairip_safe: false,
            probe: false,
            force_anchor_locator: false,
            attribute_sdk: true,
            full_capture: false,
            anti_root: false,
            extensions: Map::new(),
            learned_plaintext: Map::new(),
        };

        match preset {
            CapturePreset::Standard | CapturePreset::Custom => base,
            CapturePreset::FlutterCronetQuic => Self {
                default_fd: true,
                use_modern: true,
                quic_capture_mode: QuicCaptureMode::AppApi,
                experimental: true,
                socket_tracing: true,
                ..base
            },
            CapturePreset::FullPcapng => Self {
                // Full packet capture runs tcpdump in parallel; keep plaintext hooks off
                // so the agent focuses on keys + request context, avoiding duplicate IPC load.
                pcap_enabled: false,
                keylog_enabled: true,
                full_capture: true,
                attribute_sdk: true,
                ..base
            },
            CapturePreset::PairipSafe => Self {
                pairip_safe: true,
                no_loader_hook: true,
                ohttp_enabled: false,
                attribute_sdk: false,
                use_modern: false,
                anti_root: false,
                ..base
            },
        }
    }

    /// Serializes into the exact wire dictionary expected by `agent/fritap_agent.ts`.
    pub fn to_wire_payload(&self) -> Value {
        let mut obj = Map::new();
        obj.insert(
            "offsets".into(),
            self.offsets.clone().map(Value::String).unwrap_or(Value::Null),
        );
        obj.insert(
            "patterns".into(),
            self.patterns.clone().map(Value::String).unwrap_or(Value::Null),
        );
        obj.insert("socket_tracing".into(), Value::Bool(self.socket_tracing));
        obj.insert("defaultFD".into(), Value::Bool(self.default_fd));
        obj.insert("pcap_enabled".into(), Value::Bool(self.pcap_enabled));
        obj.insert("keylog_enabled".into(), Value::Bool(self.keylog_enabled));
        obj.insert("experimental".into(), Value::Bool(self.experimental));
        obj.insert(
            "protocol_select".into(),
            Value::String(self.protocol_select.clone()),
        );
        obj.insert(
            "install_lsass_hook".into(),
            Value::Bool(self.install_lsass_hook),
        );
        obj.insert("use_modern".into(), Value::Bool(self.use_modern));
        obj.insert(
            "library_scan".into(),
            self.library_scan.clone().unwrap_or(Value::Null),
        );
        obj.insert(
            "library_scan_enabled".into(),
            Value::Bool(self.library_scan_enabled),
        );
        obj.insert("ohttp_enabled".into(), Value::Bool(self.ohttp_enabled));
        obj.insert(
            "quic_capture_mode".into(),
            Value::String(self.quic_capture_mode.as_str().to_string()),
        );
        obj.insert("quic_only".into(), Value::Bool(self.quic_only));
        obj.insert(
            "quic_egress_headers_layer".into(),
            Value::String(self.quic_egress_headers_layer.clone()),
        );
        obj.insert("debug_output".into(), Value::Bool(self.debug_output));
        obj.insert("no_loader_hook".into(), Value::Bool(self.no_loader_hook));
        obj.insert("spawned".into(), Value::Bool(self.spawned));
        obj.insert("lean_wine".into(), Value::Bool(self.lean_wine));
        obj.insert("stealth_loader".into(), Value::Bool(self.stealth_loader));
        obj.insert("pairip_safe".into(), Value::Bool(self.pairip_safe));
        obj.insert("probe".into(), Value::Bool(self.probe));
        obj.insert(
            "force_anchor_locator".into(),
            Value::Bool(self.force_anchor_locator),
        );
        obj.insert("attribute_sdk".into(), Value::Bool(self.attribute_sdk));
        obj.insert("full_capture".into(), Value::Bool(self.full_capture));
        obj.insert("extensions".into(), Value::Object(self.extensions.clone()));
        obj.insert(
            "learned_plaintext".into(),
            Value::Object(self.learned_plaintext.clone()),
        );
        Value::Object(obj)
    }
}

/// High-level capture session options requested by the UI or CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureSessionOptions {
    pub target_package: String,
    /// Optional explicit Android UID (supports multi-user / Dual-App clones like `99910405`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_uid: Option<u32>,
    #[serde(default)]
    pub target_pids: Vec<u32>,
    #[serde(default)]
    pub also_packages: Vec<String>,
    #[serde(default)]
    pub spawn: bool,
    #[serde(default)]
    pub child_gating: bool,
    #[serde(default)]
    pub preset: CapturePreset,
    #[serde(default)]
    pub device_mode: DeviceMode,
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default)]
    pub enable_memscan: bool,
    #[serde(default)]
    pub custom_scripts: Vec<String>,
    #[serde(default)]
    pub enable_tcpdump: bool,
    #[serde(default)]
    pub tcpdump_interface: Option<String>,
    #[serde(default)]
    pub tcpdump_bpf: Option<String>,
    #[serde(default)]
    pub filter_infrastructure: bool,
    #[serde(default)]
    pub duration_secs: Option<u64>,
    #[serde(default)]
    pub quic_fallback_tcp: bool,
    #[serde(default)]
    pub note: String,
}

impl Default for CaptureSessionOptions {
    fn default() -> Self {
        Self {
            target_package: String::new(),
            target_uid: None,
            target_pids: Vec::new(),
            also_packages: Vec::new(),
            spawn: true,
            child_gating: true,
            preset: CapturePreset::Standard,
            device_mode: DeviceMode::Local,
            agent: AgentConfig::default(),
            enable_memscan: false,
            custom_scripts: Vec::new(),
            enable_tcpdump: false,
            tcpdump_interface: None,
            tcpdump_bpf: None,
            filter_infrastructure: true,
            duration_secs: None,
            quic_fallback_tcp: false,
            note: String::new(),
        }
    }
}
