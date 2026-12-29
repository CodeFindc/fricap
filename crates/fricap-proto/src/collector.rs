use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use chrono::Utc;
use fricap_frida::events::{CallerStackEvent, DatalogEvent, LifecycleEvent, RequestContextEvent};
use uuid::Uuid;

use crate::address::{direction_for_function, format_addr};
use crate::http1::{
    looks_like_http1_request, parse_http1_request_with_consumed, parse_http1_response_with_consumed,
};
use crate::http2::{looks_like_http2, H2Decoder};
use crate::models::{
    Flow, FlowCallerFrame, FlowCallerStack, FlowChunk, FlowState, ParseResult,
    RequestContextRecord, TlsMetadata,
};
use crate::websocket::decode_ws_frames;

const MAX_FLOW_CHUNKS_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_FLOWS: usize = 4000;
const MAX_REQUEST_CONTEXTS: usize = 4000;
const MAX_CONNECTIONS: usize = 2048;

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
    /// Active HTTP/1.1 Keep-Alive request/response flow queue for this socket.
    http1_req_flow: Option<String>,
    http1_pending_resp: VecDeque<String>,
    caller_stack: Option<FlowCallerStack>,
}

/// Reassembles live `friTap` agent events into structured bidirectional `Flow`s.
pub struct FlowCollector {
    connections: BTreeMap<String, ConnectionState>,
    conn_order: VecDeque<String>,
    flows: BTreeMap<String, Flow>,
    flow_order: VecDeque<String>,
    request_contexts: BTreeMap<String, RequestContextRecord>,
    req_ctx_order: VecDeque<String>,
    current_phase: Option<String>,
    max_flows: usize,
    total_bytes: usize,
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
        Self::with_max_flows(DEFAULT_MAX_FLOWS)
    }

    pub fn with_max_flows(max_flows: usize) -> Self {
        Self {
            connections: BTreeMap::new(),
            conn_order: VecDeque::new(),
            flows: BTreeMap::new(),
            flow_order: VecDeque::new(),
            request_contexts: BTreeMap::new(),
            req_ctx_order: VecDeque::new(),
            current_phase: None,
            max_flows: max_flows.max(64),
            total_bytes: 0,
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

    /// O(1) total captured payload bytes across this collector session.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn evict_old_flows(&mut self) {
        while self.flows.len() > self.max_flows {
            if let Some(oldest) = self.flow_order.pop_front() {
                self.flows.remove(&oldest);
            } else {
                break;
            }
        }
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
        let is_new = !self.request_contexts.contains_key(&ev.req_id);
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
        if is_new {
            self.req_ctx_order.push_back(ev.req_id.clone());
        }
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
        let result = Some(rec.clone());
        while self.request_contexts.len() > MAX_REQUEST_CONTEXTS {
            if let Some(old_id) = self.req_ctx_order.pop_front() {
                self.request_contexts.remove(&old_id);
            } else {
                break;
            }
        }
        result
    }

    pub fn ingest_lifecycle(&mut self, ev: LifecycleEvent) -> Vec<Flow> {
        let src_addr = format_addr(&ev.src_addr, &ev.ss_family);
        let dst_addr = format_addr(&ev.dst_addr, &ev.ss_family);
        let key = make_conn_key(&ev.client_random, &ev.ssl_session_id, &src_addr, ev.src_port, &dst_addr, ev.dst_port);
        let mut completed = Vec::new();
        if matches!(ev.event.as_str(), "destroyed" | "stream_fin") {
            let ids: Vec<String> = if let Some(conn) = self.connections.get(&key) {
                if let Some(sid) = ev.stream_id {
                    conn.flow_ids_by_stream.get(&sid).cloned().into_iter().collect()
                } else {
                    let mut all: Vec<String> = conn.flow_ids_by_stream.values().cloned().collect();
                    all.push(conn.default_flow_id.clone());
                    if let Some(ref fid) = conn.http1_req_flow {
                        all.push(fid.clone());
                    }
                    all.extend(conn.http1_pending_resp.iter().cloned());
                    all
                }
            } else {
                Vec::new()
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
            // Free socket reassembly buffers immediately when the TLS connection is destroyed.
            if ev.event == "destroyed" {
                self.connections.remove(&key);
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

        // Track total captured bytes incrementally in O(1)
        self.total_bytes = self.total_bytes.saturating_add(ev.data.len());

        // Ensure connection state exists (bounded to MAX_CONNECTIONS)
        if !self.connections.contains_key(&conn_key) {
            self.conn_order.push_back(conn_key.clone());
            while self.connections.len() >= MAX_CONNECTIONS {
                if let Some(old_k) = self.conn_order.pop_front() {
                    self.connections.remove(&old_k);
                } else {
                    break;
                }
            }
            let flow_id = Uuid::new_v4().to_string();
            self.connections.insert(
                conn_key.clone(),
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
                    http1_req_flow: None,
                    http1_pending_resp: VecDeque::new(),
                    caller_stack: None,
                },
            );
        }
        let conn = self.connections.get_mut(&conn_key).unwrap();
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
            self.evict_old_flows();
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

        // Case 2: HTTP/2 binary framing detection & incremental per-stream demultiplexing
        if conn.h2.is_some() || looks_like_http2(&conn.write_buf) || looks_like_http2(&conn.read_buf) {
            if conn.h2.is_none() {
                conn.h2 = Some(H2Decoder::new());
            }
            let touched = {
                let h2 = conn.h2.as_mut().unwrap();
                if is_write {
                    h2.feed_incremental(&mut conn.write_buf, true)
                } else {
                    h2.feed_incremental(&mut conn.read_buf, false)
                }
            };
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
                self.evict_old_flows();
                return updated;
            }
            // Wait for remaining bytes of an incomplete H2 frame without falling through to HTTP/1.1
            return Vec::new();
        }

        // Case 3: Check WebSocket upgraded connection first
        let default_is_ws = self
            .flows
            .get(&conn.default_flow_id)
            .map(|f| {
                f.response.as_ref().map(|r| r.status_code == 101).unwrap_or(false)
                    || f.detected_protocol == "WebSocket"
            })
            .unwrap_or(false);

        if default_is_ws && ev.stream_id.is_none() {
            let fid = conn.default_flow_id.clone();
            let flow = Self::ensure_flow(
                &mut self.flows,
                &mut self.flow_order,
                &fid,
                conn,
                ts,
                None,
                &self.current_phase,
                &self.package_name,
                self.pid,
            );
            Self::push_chunk(flow, direction, ts, &ev.function, None, ev.data.clone());
            flow.ended = ts;
            if !ev.data.is_empty() {
                let frames = decode_ws_frames(&ev.data, direction, ts);
                if !frames.is_empty() {
                    flow.detected_protocol = "WebSocket".to_string();
                    flow.ws_frames.extend(frames);
                }
            }
            // Do not keep accumulating WebSocket payload in HTTP reassembly buffers
            conn.write_buf.clear();
            conn.read_buf.clear();
            self.evict_old_flows();
            return vec![fid];
        }

        // Case 4: Incremental HTTP/1.x Keep-Alive request/response splitting (when no explicit QUIC stream_id)
        if ev.stream_id.is_none() {
            if is_write && looks_like_http1_request(&conn.write_buf) {
                let mut updated = Vec::new();
                while looks_like_http1_request(&conn.write_buf) {
                    let Some((req, consumed)) = parse_http1_request_with_consumed(&conn.write_buf) else {
                        break;
                    };
                    let fid = conn
                        .http1_req_flow
                        .get_or_insert_with(|| {
                            if !self.flows.contains_key(&conn.default_flow_id) {
                                conn.default_flow_id.clone()
                            } else {
                                Uuid::new_v4().to_string()
                            }
                        })
                        .clone();
                    let flow = Self::ensure_flow(
                        &mut self.flows,
                        &mut self.flow_order,
                        &fid,
                        conn,
                        ts,
                        None,
                        &self.current_phase,
                        &self.package_name,
                        self.pid,
                    );
                    if updated.is_empty() {
                        Self::push_chunk(flow, direction, ts, &ev.function, None, ev.data.clone());
                    }
                    flow.detected_protocol = req.protocol.clone();
                    flow.ended = ts;
                    let is_complete = req.is_complete;
                    flow.request = Some(req);
                    updated.push(fid.clone());

                    if is_complete && consumed > 0 {
                        conn.write_buf.drain(..consumed);
                        conn.http1_req_flow = None;
                        if !conn.http1_pending_resp.contains(&fid) {
                            conn.http1_pending_resp.push_back(fid);
                        }
                    } else {
                        break;
                    }
                }
                if !updated.is_empty() {
                    self.evict_old_flows();
                    return updated;
                }
            } else if !is_write && conn.read_buf.starts_with(b"HTTP/") {
                let mut updated = Vec::new();
                while conn.read_buf.starts_with(b"HTTP/") {
                    let Some((resp, consumed)) = parse_http1_response_with_consumed(&conn.read_buf) else {
                        break;
                    };
                    let fid = conn
                        .http1_pending_resp
                        .front()
                        .cloned()
                        .or_else(|| conn.http1_req_flow.clone())
                        .unwrap_or_else(|| conn.default_flow_id.clone());
                    let flow = Self::ensure_flow(
                        &mut self.flows,
                        &mut self.flow_order,
                        &fid,
                        conn,
                        ts,
                        None,
                        &self.current_phase,
                        &self.package_name,
                        self.pid,
                    );
                    if updated.is_empty() {
                        Self::push_chunk(flow, direction, ts, &ev.function, None, ev.data.clone());
                    }
                    if flow.detected_protocol.is_empty()
                        || resp.protocol == "WebSocket"
                        || resp.protocol == "gRPC"
                    {
                        flow.detected_protocol = resp.protocol.clone();
                    }
                    let is_complete = resp.is_complete;
                    let is_ws_upgrade = resp.status_code == 101;
                    if is_complete {
                        flow.state = FlowState::Complete;
                    }
                    flow.ended = ts;
                    flow.response = Some(resp);
                    updated.push(fid.clone());

                    if is_ws_upgrade {
                        conn.default_flow_id = fid;
                        conn.read_buf.clear();
                        conn.write_buf.clear();
                        conn.http1_pending_resp.clear();
                        break;
                    }
                    if is_complete && consumed > 0 {
                        conn.read_buf.drain(..consumed);
                        if conn.http1_pending_resp.front().map(String::as_str) == Some(fid.as_str()) {
                            conn.http1_pending_resp.pop_front();
                        }
                    } else {
                        break;
                    }
                }
                if !updated.is_empty() {
                    self.evict_old_flows();
                    return updated;
                }
            }
        }

        // Case 5: Default flow (incomplete HTTP/1.x headers, QUIC stream, raw TLS)
        let fid = if let Some(sid) = ev.stream_id {
            conn.flow_ids_by_stream
                .entry(sid)
                .or_insert_with(|| Uuid::new_v4().to_string())
                .clone()
        } else if is_write {
            conn.http1_req_flow
                .clone()
                .unwrap_or_else(|| conn.default_flow_id.clone())
        } else {
            conn.http1_pending_resp
                .front()
                .cloned()
                .unwrap_or_else(|| conn.default_flow_id.clone())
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

        self.evict_old_flows();
        vec![fid]
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_flow<'a>(
        flows: &'a mut BTreeMap<String, Flow>,
        order: &mut VecDeque<String>,
        fid: &str,
        conn: &ConnectionState,
        ts: f64,
        stream_id: Option<u64>,
        phase: &Option<String>,
        package_name: &str,
        pid: Option<u32>,
    ) -> &'a mut Flow {
        if !flows.contains_key(fid) {
            order.push_back(fid.to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_dl(func: &str, data: &[u8]) -> DatalogEvent {
        DatalogEvent {
            function: func.to_string(),
            direction: None,
            protocol: "tls".to_string(),
            ss_family: "AF_INET".to_string(),
            src_addr: fricap_frida::events::AddrField::Text("10.0.0.2".to_string()),
            src_port: 54321,
            dst_addr: fricap_frida::events::AddrField::Text("93.184.216.34".to_string()),
            dst_port: 443,
            ssl_session_id: "sess1".to_string(),
            client_random: "cr1".to_string(),
            library: Some("libssl.so".to_string()),
            stream_id: None,
            quic_scid: String::new(),
            quic_dcid: String::new(),
            http3_headers: None,
            quic_stream_type: None,
            quic_payload: None,
            quic_midstream: None,
            stream_offset: None,
            fin: None,
            held_ms: None,
            data: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn splits_keep_alive_http1_flows_and_tracks_bytes_o1() {
        let mut c = FlowCollector::new();
        let req1 = b"GET /one HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let req2 = b"POST /two HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\nbody";
        let resp2 = b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\ndone";

        c.ingest_datalog(mk_dl("SSL_write", req1));
        c.ingest_datalog(mk_dl("SSL_read", resp1));
        c.ingest_datalog(mk_dl("SSL_write", req2));
        c.ingest_datalog(mk_dl("SSL_read", resp2));

        assert_eq!(c.flow_count(), 2);
        assert_eq!(c.total_bytes(), req1.len() + resp1.len() + req2.len() + resp2.len());
        let flows = c.flows();
        assert_eq!(flows[0].request.as_ref().unwrap().url, "https://a.test/one");
        assert_eq!(flows[0].response.as_ref().unwrap().status_code, 200);
        assert_eq!(flows[1].request.as_ref().unwrap().url, "https://a.test/two");
        assert_eq!(flows[1].response.as_ref().unwrap().status_code, 201);
        assert_eq!(&flows[1].response.as_ref().unwrap().body[..], b"done");
    }
}
