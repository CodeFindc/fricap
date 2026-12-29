use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AddrField {
    Int(u64),
    Text(String),
}

impl Default for AddrField {
    fn default() -> Self {
        Self::Int(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatalogEvent {
    #[serde(default = "default_tls")]
    pub protocol: String,
    #[serde(default)]
    pub function: String,
    #[serde(default)]
    pub src_addr: AddrField,
    #[serde(default)]
    pub dst_addr: AddrField,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default = "default_af_inet")]
    pub ss_family: String,
    #[serde(default)]
    pub ssl_session_id: String,
    #[serde(default)]
    pub client_random: String,
    #[serde(default)]
    pub stream_id: Option<u64>,
    #[serde(default)]
    pub quic_scid: String,
    #[serde(default)]
    pub quic_dcid: String,
    #[serde(default)]
    pub http3_headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    pub quic_stream_type: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub quic_payload: Option<String>,
    #[serde(default)]
    pub quic_midstream: Option<bool>,
    #[serde(default)]
    pub stream_offset: Option<u64>,
    #[serde(default)]
    pub fin: Option<bool>,
    #[serde(default)]
    pub library: Option<String>,
    #[serde(default)]
    pub held_ms: Option<u64>,
    #[serde(skip)]
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleEvent {
    #[serde(default = "default_tls")]
    pub protocol: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub ssl_session_id: String,
    #[serde(default)]
    pub client_random: String,
    #[serde(default)]
    pub src_addr: AddrField,
    #[serde(default)]
    pub dst_addr: AddrField,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default = "default_af_inet")]
    pub ss_family: String,
    #[serde(default)]
    pub stream_id: Option<u64>,
    #[serde(default)]
    pub quic_scid: String,
    #[serde(default)]
    pub quic_dcid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerFrame {
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub symbol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerStackEvent {
    #[serde(default = "default_tls")]
    pub protocol: String,
    #[serde(default)]
    pub ssl_session_id: String,
    #[serde(default)]
    pub client_random: String,
    #[serde(default)]
    pub src_addr: AddrField,
    #[serde(default)]
    pub dst_addr: AddrField,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default = "default_af_inet")]
    pub ss_family: String,
    #[serde(default)]
    pub transport_module: String,
    #[serde(default)]
    pub thread_name: String,
    #[serde(default)]
    pub tid: Option<u64>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub native_frames: Vec<CallerFrame>,
    #[serde(default)]
    pub java_frames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContextEvent {
    #[serde(default = "default_tls")]
    pub protocol: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub req_id: String,
    #[serde(default)]
    pub stack_kind: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub frames: Vec<String>,
    #[serde(default)]
    pub thread: Option<String>,
    #[serde(default)]
    pub tid: Option<u64>,
    #[serde(default)]
    pub t_ms: Option<f64>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub negotiated_protocol: Option<String>,
    #[serde(default)]
    pub cached: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub webview_id: Option<String>,
    #[serde(default)]
    pub main_frame: Option<bool>,
}

#[derive(Debug, Clone)]
pub enum AgentEvent {
    Keylog {
        protocol: String,
        line: String,
    },
    Datalog(DatalogEvent),
    Lifecycle(LifecycleEvent),
    LibraryDetected {
        protocol: String,
        library: String,
        message: String,
        path: String,
    },
    AntiTamperDetected {
        raw: Value,
    },
    PlatformReport {
        platform: String,
        target: String,
        probe: bool,
        abi: u32,
    },
    AgentReady,
    CallerStack(CallerStackEvent),
    RequestContext(RequestContextEvent),
    Console {
        level: String,
        text: String,
    },
    Netlog {
        raw: Value,
    },
    OhttpPlaintext {
        direction: String,
        source: String,
        data: Bytes,
    },
    OtherKeyMaterial {
        content_type: String,
        protocol: String,
        raw: Value,
    },
    LearnedOffsets {
        content_type: String,
        raw: Value,
    },
    ScriptError {
        description: String,
        stack: String,
    },
    Unknown {
        content_type: String,
        raw: Value,
    },
}

fn default_tls() -> String {
    "tls".to_string()
}

fn default_af_inet() -> String {
    "AF_INET".to_string()
}
