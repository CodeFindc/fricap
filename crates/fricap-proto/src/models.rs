use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }

    pub fn parse_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" | "med" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "info" | "informational" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub source: String,
    #[serde(default)]
    pub flow_id: String,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub evidence: Map<String, Value>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

fn default_confidence() -> f64 {
    1.0
}

impl Finding {
    pub fn category(&self) -> &str {
        self.metadata
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("other")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FlowState {
    Active,
    #[default]
    Complete,
    Incomplete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowChunk {
    pub direction: String, // "read" | "write"
    pub timestamp: f64,
    pub function: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u64>,
    #[serde(skip)]
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParseResult {
    pub protocol: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub status_code: u16,
    #[serde(default)]
    pub status_text: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(skip)]
    pub body: Bytes,
    #[serde(default)]
    pub body_size: usize,
    #[serde(default)]
    pub is_complete: bool,
    #[serde(default)]
    pub is_request: bool,
    #[serde(default)]
    pub content_encoding: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub stream_id: u64,
    #[serde(default)]
    pub is_control_frame: bool,
    #[serde(default)]
    pub body_from_chunks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsMetadata {
    #[serde(default)]
    pub library: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub cipher: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowCallerFrame {
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub symbol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowCallerStack {
    #[serde(default)]
    pub transport_module: String,
    #[serde(default)]
    pub thread_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub native_frames: Vec<FlowCallerFrame>,
    #[serde(default)]
    pub java_frames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttributionTransport {
    pub module: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttributionOriginator {
    pub sdk: String,
    pub vendor: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowAttribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<AttributionTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub originator: Option<AttributionOriginator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Flow {
    pub flow_id: String,
    pub connection_id: String,
    pub src_addr: String,
    pub src_port: u16,
    pub dst_addr: String,
    pub dst_port: u16,
    #[serde(default)]
    pub ssl_session_id: String,
    #[serde(default)]
    pub client_random: String,
    pub state: FlowState,
    pub started: f64,
    pub ended: f64,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub detected_protocol: String,
    #[serde(default)]
    pub stream_id: Option<u64>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub chunks: Vec<FlowChunk>,
    #[serde(default)]
    pub request: Option<ParseResult>,
    #[serde(default)]
    pub response: Option<ParseResult>,
    #[serde(default)]
    pub ohttp_inner_request: Option<ParseResult>,
    #[serde(default)]
    pub ohttp_inner_response: Option<ParseResult>,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_stack: Option<FlowCallerStack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<FlowAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsMetadata>,
    #[serde(default)]
    pub hook_function: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub finding_count: usize,
    #[serde(default)]
    pub max_severity: Option<Severity>,
    #[serde(default)]
    pub ws_frames: Vec<crate::websocket::WsFrame>,
    /// Optional raw JSON layers array preserved from `.tap` v3 round-trips.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_layers: Vec<Value>,
}

impl Flow {
    pub fn total_bytes(&self) -> usize {
        self.chunks.iter().map(|c| c.data.len()).sum()
    }

    pub fn display_host(&self) -> String {
        if let Some(ref req) = self.request {
            if !req.host.is_empty() {
                return req.host.clone();
            }
            if let Some(h) = req.headers.get("host").or_else(|| req.headers.get(":authority")) {
                if !h.is_empty() {
                    return h.clone();
                }
            }
        }
        if let Some(ref tls) = self.tls {
            if !tls.sni.is_empty() {
                return tls.sni.clone();
            }
        }
        if !self.dst_addr.is_empty() {
            return format!("{}:{}", self.dst_addr, self.dst_port);
        }
        "unknown".to_string()
    }

    pub fn display_protocol(&self) -> String {
        if !self.detected_protocol.is_empty() {
            return self.detected_protocol.clone();
        }
        if let Some(ref req) = self.request {
            if !req.protocol.is_empty() && req.protocol != "unknown" {
                return req.protocol.clone();
            }
        }
        if let Some(ref resp) = self.response {
            if !resp.protocol.is_empty() && resp.protocol != "unknown" {
                return resp.protocol.clone();
            }
        }
        if !self.transport.is_empty() {
            return self.transport.clone();
        }
        "unknown".to_string()
    }

    pub fn to_summary(&self, flow_ref: Option<String>) -> FlowSummary {
        let req = self.request.as_ref();
        let resp = self.response.as_ref();
        let duration = if self.ended >= self.started && self.started > 0.0 {
            self.ended - self.started
        } else {
            0.0
        };
        FlowSummary {
            flow_id: self.flow_id.clone(),
            flow_ref,
            connection_id: self.connection_id.clone(),
            src_addr: self.src_addr.clone(),
            src_port: self.src_port,
            dst_addr: self.dst_addr.clone(),
            dst_port: self.dst_port,
            ssl_session_id: self.ssl_session_id.clone(),
            state: self.state.clone(),
            started: self.started,
            ended: self.ended,
            duration,
            transport: if self.transport.is_empty() {
                "tls".to_string()
            } else {
                self.transport.clone()
            },
            protocol: self.display_protocol(),
            method: req.map(|r| r.method.clone()).unwrap_or_default(),
            url: req.map(|r| r.url.clone()).unwrap_or_default(),
            host: self.display_host(),
            status_code: resp.map(|r| r.status_code).unwrap_or(0),
            status_text: resp.map(|r| r.status_text.clone()).unwrap_or_default(),
            content_type: resp
                .map(|r| r.content_type.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| req.map(|r| r.content_type.clone()))
                .unwrap_or_default(),
            body_size: resp
                .map(|r| r.body_size)
                .or_else(|| req.map(|r| r.body_size))
                .unwrap_or(0),
            total_bytes: self.total_bytes(),
            detected_protocol: self.detected_protocol.clone(),
            process_name: self.process_name.clone(),
            tls_sni: self.tls.as_ref().map(|t| t.sni.clone()).unwrap_or_default(),
            tls_alpn: self.tls.as_ref().map(|t| t.alpn.clone()).unwrap_or_default(),
            sdk: self
                .attribution
                .as_ref()
                .and_then(|a| a.originator.as_ref())
                .map(|o| o.sdk.clone())
                .or_else(|| self.sdk.clone()),
            sdk_category: self
                .attribution
                .as_ref()
                .and_then(|a| a.originator.as_ref())
                .map(|o| o.category.clone()),
            transport_kind: self
                .attribution
                .as_ref()
                .and_then(|a| a.transport.as_ref())
                .map(|t| t.kind.clone()),
            tag_count: self.tags.len(),
            finding_count: self.finding_count,
            max_severity: self.max_severity,
            has_notes: !self.notes.is_empty(),
            has_request: req.is_some(),
            has_response: resp.is_some(),
            stream_id: self.stream_id,
            phase: self.phase.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSummary {
    pub flow_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_ref: Option<String>,
    pub connection_id: String,
    pub src_addr: String,
    pub src_port: u16,
    pub dst_addr: String,
    pub dst_port: u16,
    pub ssl_session_id: String,
    pub state: FlowState,
    pub started: f64,
    pub ended: f64,
    pub duration: f64,
    pub transport: String,
    pub protocol: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub status_code: u16,
    pub status_text: String,
    #[serde(default)]
    pub content_type: String,
    pub body_size: usize,
    pub total_bytes: usize,
    pub detected_protocol: String,
    pub process_name: String,
    pub tls_sni: String,
    pub tls_alpn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_kind: Option<String>,
    pub tag_count: usize,
    pub finding_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    pub has_notes: bool,
    pub has_request: bool,
    pub has_response: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseMarker {
    pub t: f64,
    pub at: String,
    pub t_rel: f64,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContextRecord {
    pub req_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub frames: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t_start: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t_end: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webview_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_frame: Option<bool>,
    #[serde(default)]
    pub flow_ids: Vec<String>,
}
