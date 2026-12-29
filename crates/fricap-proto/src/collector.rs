use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::Utc;
use fricap_frida::events::{CallerStackEvent, DatalogEvent, LifecycleEvent, RequestContextEvent};
use uuid::Uuid;

use crate::address::{direction_for_function, format_addr};
use crate::http1::{looks_like_http1_request, parse_http1_request, parse_http1_response};
use crate::http2::{looks_like_http2, H2Decoder};
use crate::models::{
    Flow, FlowCallerFrame, FlowCallerStack, FlowChunk, FlowState, ParseResult,
    RequestContextRecord, TlsMetadata,
};
use crate::websocket::decode_ws_frames;

const MAX_FLOW_CHUNKS_BYTES: usize = 16 * 1024 * 1024;

struct ConnectionState {
    conn_id: String,
    src_addr: String,
    src_port: u16,
    dst_addr: String,
    dst_port: u16,
    ssl_session_id: String,
    client_random: String,
    library: String,
    transport: String,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
    h2: Option<H2Decoder>,
    flow_ids_by_stream: BTreeMap<u64, String>,
    default_flow_id: String,
    caller_stack: Option<FlowCallerStack>,
}

/// Reassembles live `friTap` agent events into structured bidirectional `Flow`s.
pub struct FlowCollector {
    connections: BTreeMap<String, ConnectionState>,
    flows: BTreeMap<String, Flow>,
    flow_order: Vec<String>,
    request_contexts: BTreeMap<String, RequestContextRecord>,
    current_phase: Option<String>,
    pub package_name: String,
    pub pid: Option<u32>,
}

impl Default for FlowCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowCollector {
    pub fn new() -> Self {
        Self {
            connections: BTreeMap::new(),
            flows: BTreeMap::new(),
            flow_order: Vec::new(),
            request_contexts: BTreeMap::new(),
            current_phase: None,
            package_name: String::new(),
            pid: None,
        }
    }

    pub fn set_phase(&mut self, label: Option<String>) {
        self.current_phase = label;
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn flows(&self) -> Vec<Flow> {
        self.flow_order
            .iter()
            .filter_map(|id| self.flows.get(id).cloned())
            .collect()
    }

    pub fn get_flow(&self, flow_id: &str) -> Option<&Flow> {
        self.flows.get(flow_id)
    }

    pub fn get_flow_mut(&mut self, flow_id: &str) -> Option<&mut Flow> {
        self.flows.get_mut(flow_id)
    }

    pub fn request_contexts(&self) -> Vec<RequestContextRecord> {
        self.request_contexts.values().cloned().collect()
    }

    pub fn ingest_caller_stack(&mut self, ev: CallerStackEvent) {
        let src_addr = format_addr(&ev.src_addr, &ev.ss_family);
        let dst_addr = format_addr(&ev.dst_addr, &ev.ss_family);
        let key = make_conn_key(&ev.client_random, &ev.ssl_session_id, &src_addr, ev.src_port, &dst_addr, ev.dst_port);
        let stack = FlowCallerStack {
            transport_module: ev.transport_module,
            thread_name: ev.thread_name,
            tid: ev.tid,
            pid: ev.pid,
            native_frames: ev
                .native_frames
                .into_iter()
                .take(8)
                .map(|f| FlowCallerFrame {
                    module: f.module,
                    symbol: f.symbol,
                })
                .collect(),
            java_frames: ev.java_frames.into_iter().take(8).collect(),
        };
        if let Some(conn) = self.connections.get_mut(&key) {
            conn.caller_stack = Some(stack.clone());
            for fid in conn.flow_ids_by_stream.values() {
                if let Some(flow) = self.flows.get_mut(fid) {
                    if flow.caller_stack.is_none() {
                        flow.caller_stack = Some(stack.clone());
                    }
                }
            }
            if let Some(flow) = self.flows.get_mut(&conn.default_flow_id) {
                if flow.caller_stack.is_none() {
                    flow.caller_stack = Some(stack);
                }
            }
        }
    }

    pub fn ingest_request_context(&mut self, ev: RequestContextEvent) -> Option<RequestContextRecord> {
        if ev.req_id.is_empty() {
            return None;
        }
        let now = ev.t_ms.map(|ms| ms / 1000.0).unwrap_or_else(now_epoch);
        let rec = self
            .request_contexts
            .entry(ev.req_id.clone())
            .or_insert_with(|| RequestContextRecord {
                req_id: ev.req_id.clone(),
                stack_kind: None,
                url: None,
                method: None,
                frames: Vec::new(),
                thread: None,
                tid: None,
                t_start: Some(now),
                t_end: None,
                status: None,
                negotiated_protocol: None,
                cached: None,
                error: None,
                webview_id: None,
                main_frame: None,
                flow_ids: Vec::new(),
            });
        if ev.stack_kind.is_some() {
            rec.stack_kind = ev.stack_kind;
        }
        if ev.url.is_some() {
            rec.url = ev.url;
        }
        if ev.method.is_some() {
            rec.method = ev.method;
        }
        if !ev.frames.is_empty() {
            rec.frames = ev.frames.into_iter().take(32).collect();
        }
        if ev.thread.is_some() {
            rec.thread = ev.thread;
        }
        if ev.tid.is_some() {
            rec.tid = ev.tid;
        }
        if ev.status.is_some() {
            rec.status = ev.status;
        }
        if ev.negotiated_protocol.is_some() {
            rec.negotiated_protocol = ev.negotiated_protocol;
        }
        if ev.cached.is_some() {
            rec.cached = ev.cached;
        }
        if ev.error.is_some() {
            rec.error = ev.error;
        }
        if ev.webview_id.is_some() {
            rec.webview_id = ev.webview_id;
        }
        if ev.main_frame.is_some() {
            rec.main_frame = ev.main_frame;
        }
        if matches!(ev.event.as_str(), "end" | "response") {
            rec.t_end = Some(now);
        }

        // Best-effort join by canonical URL/method onto recent matching flow
        if let (Some(ref url), Some(ref method)) = (&rec.url, &rec.method) {
            for fid in self.flow_order.iter().rev().take(64) {
                if let Some(flow) = self.flows.get_mut(fid) {
                    if let Some(ref req) = flow.request {
                        if req.method.eq_ignore_ascii_case(method) && req.url == *url {
                            if !rec.flow_ids.contains(fid) {
                                rec.flow_ids.push(fid.clone());
                            }
                            if flow.caller_stack.is_none() && !rec.frames.is_empty() {
                                flow.caller_stack = Some(FlowCallerStack {
                                    transport_module: rec.stack_kind.clone().unwrap_or_default(),
                                    thread_name: rec.thread.clone().unwrap_or_default(),
                                    tid: rec.tid,
                                    pid: self.pid,
                                    native_frames: Vec::new(),
                                    java_frames: rec.frames.iter().take(8).cloned().collect(),
                                });
                            }
                            break;
                        }
                    }
                }
            }
        }
        Some(rec.clone())
    }

    pub fn ingest_lifecycle(&mut self, ev: LifecycleEvent) -> Vec<Flow> {
        let src_addr = format_addr(&ev.src_addr, &ev.ss_family);
        let dst_addr = format_addr(&ev.dst_addr, &ev.ss_family);
        let key = make_conn_key(&ev.client_random, &ev.ssl_session_id, &src_addr, ev.src_port, &dst_addr, ev.dst_port);
        let mut completed = Vec::new();
        if matches!(ev.event.as_str(), "destroyed" | "stream_fin") {
            if let Some(conn) = self.connections.get(&key) {
                let ids: Vec<String> = if let Some(sid) = ev.stream_id {
                    conn.flow_ids_by_stream.get(&sid).cloned().into_iter().collect()
                } else {
                    let mut all: Vec<String> = conn.flow_ids_by_stream.values().cloned().collect();
                    all.push(conn.default_flow_id.clone());
                    all
                };
                for id in ids {
                    if let Some(flow) = self.flows.get_mut(&id) {
                        if flow.state == FlowState::Active {
                            flow.state = FlowState::Complete;
                            flow.ended = now_epoch();
                            completed.push(flow.clone());
                        }
                    }
                }
            }
        }
        completed
    }

    /// Ingests one decrypted `datalog` event and returns updated/created `Flow` IDs.
    pub fn ingest_datalog(&mut self, ev: DatalogEvent) -> Vec<String> {
        let ts = now_epoch();
        let src_addr = format_addr(&ev.src_addr, &ev.ss_family);
        let dst_addr = format_addr(&ev.dst_addr, &ev.ss_family);
        let direction = direction_for_function(&ev.function, ev.direction.as_deref());
        let is_write = direction == "write";

        // Normalize tuple so read/write of the same socket share one key.
        let (norm_src, norm_sp, norm_dst, norm_dp) = if is_write {
            (&src_addr, ev.src_port, &dst_addr, ev.dst_port)
        } else {
            (&dst_addr, ev.dst_port, &src_addr, ev.src_port)
        };
        let conn_key = make_conn_key(
            &ev.client_random,
            &ev.ssl_session_id,
            norm_src,
            norm_sp,
            norm_dst,
            norm_dp,
        );

        let library = ev.library.clone().unwrap_or_default();
        let transport = if ev.protocol == "quic" || ev.stream_id.is_some() && !ev.quic_scid.is_empty() {
            "quic".to_string()
        } else {
            ev.protocol.clone()
        };

        // Ensure connection state exists
        let conn = self.connections.entry(conn_key.clone()).or_insert_with(|| {
            let flow_id = Uuid::new_v4().to_string();
            ConnectionState {
                conn_id: Uuid::new_v4().to_string(),
                src_addr: norm_src.clone(),
                src_port: norm_sp,
                dst_addr: norm_dst.clone(),
                dst_port: norm_dp,
                ssl_session_id: ev.ssl_session_id.clone(),
                client_random: ev.client_random.clone(),
                library: library.clone(),
                transport: transport.clone(),
                write_buf: Vec::new(),
                read_buf: Vec::new(),
                h2: None,
                flow_ids_by_stream: BTreeMap::new(),
                default_flow_id: flow_id,
                caller_stack: None,
            }
        });
        if conn.library.is_empty() && !library.is_empty() {
            conn.library = library;
        }

        // Case 1: Pre-decoded HTTP/3 app-api headers (QUICHE Boundary 4)
        if let Some(ref h3_hdrs) = ev.http3_headers {
            let sid = ev.stream_id.unwrap_or(0);
            let fid = conn
                .flow_ids_by_stream
                .entry(sid)
                .or_insert_with(|| Uuid::new_v4().to_string())
                .clone();
            let flow = Self::ensure_flow(&mut self.flows, &mut self.flow_order, &fid, conn, ts, Some(sid), &self.current_phase, &self.package_name, self.pid);
            let mut map = BTreeMap::new();
            for (k, v) in h3_hdrs {
                map.insert(k.to_ascii_lowercase(), v.clone());
            }
            if is_write {
                let method = map.get(":method").cloned().unwrap_or_default();
                let host = map.get(":authority").or_else(|| map.get("host")).cloned().unwrap_or_default();
                let path = map.get(":path").cloned().unwrap_or_default();
                let url = if !host.is_empty() && !path.is_empty() {
                    format!("https://{host}{path}")
                } else {
                    path
                };
                flow.request = Some(ParseResult {
                    protocol: "HTTP/3".to_string(),
                    method,
                    url,
                    host,
                    headers: map,
                    is_request: true,
                    stream_id: sid,
                    ..Default::default()
                });
            } else {
                let status_code = map.get(":status").and_then(|s| s.parse().ok()).unwrap_or(0);
                flow.response = Some(ParseResult {
                    protocol: "HTTP/3".to_string(),
                    status_code,
                    headers: map,
                    is_request: false,
                    stream_id: sid,
                    ..Default::default()
                });
            }
            flow.detected_protocol = "HTTP/3".to_string();
            flow.ended = ts;
            if !ev.data.is_empty() {
                Self::push_chunk(flow, direction, ts, &ev.function, Some(sid), ev.data);
            }
            return vec![fid];
        }

        // Append bytes to connection direction buffer
        if is_write {
            if conn.write_buf.len() + ev.data.len() <= MAX_FLOW_CHUNKS_BYTES {
                conn.write_buf.extend_from_slice(&ev.data);
            }
        } else if conn.read_buf.len() + ev.data.len() <= MAX_FLOW_CHUNKS_BYTES {
            conn.read_buf.extend_from_slice(&ev.data);
        }

        // Case 2: HTTP/2 binary framing detection & per-stream demultiplexing
        if conn.h2.is_some() || looks_like_http2(&conn.write_buf) || looks_like_http2(&conn.read_buf) {
            if conn.h2.is_none() {
                conn.h2 = Some(H2Decoder::new());
            }
            let buf_ref = if is_write {
                &conn.write_buf
            } else {
                &conn.read_buf
            };
            let touched = conn.h2.as_mut().unwrap().feed(buf_ref, is_write);
            if !touched.is_empty() {
                let mut updated = Vec::new();
                for sid in touched {
                    let fid = conn
                        .flow_ids_by_stream
                        .entry(sid as u64)
                        .or_insert_with(|| Uuid::new_v4().to_string())
                        .clone();
                    let flow = Self::ensure_flow(
                        &mut self.flows,
                        &mut self.flow_order,
                        &fid,
                        conn,
                        ts,
                        Some(sid as u64),
                        &self.current_phase,
                        &self.package_name,
                        self.pid,
                    );
                    if let Some(st) = conn.h2.as_ref().unwrap().streams.get(&sid) {
                        let (req, resp) = H2Decoder::build_parse_results(st);
                        if let Some(r) = req {
                            flow.detected_protocol = r.protocol.clone();
                            flow.request = Some(r);
                        }
                        if let Some(r) = resp {
                            if flow.detected_protocol.is_empty() {
                                flow.detected_protocol = r.protocol.clone();
                            }
                            flow.response = Some(r);
                        }
                        if st.req_end && st.resp_end {
                            flow.state = FlowState::Complete;
                        }
                    }
                    flow.ended = ts;
                    if !ev.data.is_empty() && ev.stream_id == Some(sid as u64) {
                        Self::push_chunk(flow, direction, ts, &ev.function, Some(sid as u64), ev.data.clone());
                    }
                    updated.push(fid);
                }
                return updated;
            }
        }

        // Case 3: Default flow (HTTP/1.1, WebSocket after 101, QUIC stream, raw TLS)
        let fid = if let Some(sid) = ev.stream_id {
            conn.flow_ids_by_stream
                .entry(sid)
                .or_insert_with(|| Uuid::new_v4().to_string())
                .clone()
        } else {
            conn.default_flow_id.clone()
        };

        let flow = Self::ensure_flow(
            &mut self.flows,
            &mut self.flow_order,
            &fid,
            conn,
            ts,
            ev.stream_id,
            &self.current_phase,
            &self.package_name,
            self.pid,
        );
        Self::push_chunk(flow, direction, ts, &ev.function, ev.stream_id, ev.data.clone());
        flow.ended = ts;

        // Re-parse HTTP/1.x or WebSocket frames
        let is_ws = flow
            .response
            .as_ref()
            .map(|r| r.status_code == 101)
            .unwrap_or(false)
            || flow.detected_protocol == "WebSocket";

        if is_ws && !ev.data.is_empty() {
            let frames = decode_ws_frames(&ev.data, direction, ts);
            if !frames.is_empty() {
                flow.detected_protocol = "WebSocket".to_string();
                flow.ws_frames.extend(frames);
            }
        } else if is_write && looks_like_http1_request(&conn.write_buf) {
            if let Some(req) = parse_http1_request(&conn.write_buf) {
                flow.detected_protocol = req.protocol.clone();
                flow.request = Some(req);
            }
        } else if !is_write && conn.read_buf.starts_with(b"HTTP/") {
            if let Some(resp) = parse_http1_response(&conn.read_buf) {
                if flow.detected_protocol.is_empty() || resp.protocol == "WebSocket" || resp.protocol == "gRPC" {
                    flow.detected_protocol = resp.protocol.clone();
                }
                if resp.is_complete {
                    flow.state = FlowState::Complete;
                }
                flow.response = Some(resp);
            }
        }

        vec![fid]
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_flow<'a>(
        flows: &'a mut BTreeMap<String, Flow>,
        order: &mut Vec<String>,
        fid: &str,
        conn: &ConnectionState,
        ts: f64,
        stream_id: Option<u64>,
        phase: &Option<String>,
        package_name: &str,
        pid: Option<u32>,
    ) -> &'a mut Flow {
        if !flows.contains_key(fid) {
            order.push(fid.to_string());
            let tls = if !conn.library.is_empty() {
                Some(TlsMetadata {
                    library: conn.library.clone(),
                    ..Default::default()
                })
            } else {
                None
            };
            flows.insert(
                fid.to_string(),
                Flow {
                    flow_id: fid.to_string(),
                    connection_id: conn.conn_id.clone(),
                    src_addr: conn.src_addr.clone(),
                    src_port: conn.src_port,
                    dst_addr: conn.dst_addr.clone(),
                    dst_port: conn.dst_port,
                    ssl_session_id: conn.ssl_session_id.clone(),
                    client_random: conn.client_random.clone(),
                    state: FlowState::Active,
                    started: ts,
                    ended: ts,
                    transport: conn.transport.clone(),
                    stream_id,
                    caller_stack: conn.caller_stack.clone(),
                    tls,
                    package_name: package_name.to_string(),
                    process_name: package_name.to_string(),
                    pid,
                    phase: phase.clone(),
                    ..Default::default()
                },
            );
        }
        flows.get_mut(fid).unwrap()
    }

    fn push_chunk(
        flow: &mut Flow,
        direction: &str,
        timestamp: f64,
        function: &str,
        stream_id: Option<u64>,
        data: Bytes,
    ) {
        if data.is_empty() {
            return;
        }
        if flow.hook_function.is_empty() {
            flow.hook_function = function.to_string();
        }
        if flow.total_bytes() + data.len() > MAX_FLOW_CHUNKS_BYTES {
            flow.truncated = true;
            return;
        }
        flow.chunks.push(FlowChunk {
            direction: direction.to_string(),
            timestamp,
            function: function.to_string(),
            stream_id,
            data,
        });
    }

    /// Finalizes all still-active flows (called at capture stop).
    pub fn finalize_all(&mut self) {
        let now = now_epoch();
        for flow in self.flows.values_mut() {
            if flow.state == FlowState::Active {
                flow.state = if flow.request.is_some() || flow.response.is_some() {
                    FlowState::Complete
                } else {
                    FlowState::Incomplete
                };
                flow.ended = flow.ended.max(now);
            }
        }
    }
}

fn make_conn_key(
    client_random: &str,
    ssl_session_id: &str,
    src: &str,
    sp: u16,
    dst: &str,
    dp: u16,
) -> String {
    if !client_random.is_empty() {
        format!("cr:{client_random}")
    } else if !ssl_session_id.is_empty() {
        format!("sid:{ssl_session_id}")
    } else {
        format!("4t:{src}:{sp}->{dst}:{dp}")
    }
}

pub fn now_epoch() -> f64 {
    Utc::now().timestamp_millis() as f64 / 1000.0
}
