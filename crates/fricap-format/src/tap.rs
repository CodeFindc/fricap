//! Binary `.tap` v1 container reader & writer compatible with upstream
//! `fkie-cad/friTap` (`friTap/flow/tap_format.py`, `FLOW_SCHEMA_VERSION = 3`).
//!
//! Layout:
//!   [HEADER 64 bytes]
//!   [RECORD]*
//!   [FLOW_INDEX record] (optional for partial captures)
//!   [FOOTER 16 bytes]

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use fricap_proto::{
    Finding, Flow, FlowCallerFrame, FlowCallerStack, FlowChunk, FlowState, ParseResult,
    RequestContextRecord, Severity, TlsMetadata,
};

pub const MAGIC: &[u8; 4] = b"TAP\x01";
pub const FORMAT_VERSION: u16 = 1;
pub const FLOW_SCHEMA_VERSION: u32 = 3;

pub const FLAG_HAS_INDEX: u16 = 0x0001;
pub const FLAG_HAS_FINDINGS: u16 = 0x0002;
pub const FLAG_HAS_REQUEST_CONTEXTS: u16 = 0x0004;

pub const REC_FLOW: u8 = 0x01;
pub const REC_KEYLOG: u8 = 0x02;
pub const REC_META: u8 = 0x03;
pub const REC_FINDING: u8 = 0x04;
pub const REC_REQUEST_CONTEXT: u8 = 0x05;
pub const REC_FLOW_INDEX: u8 = 0x10;

pub const SYNC_MARKER: &[u8; 4] = b"\xF7\xA9\x00\x00";
pub const FOOTER_MAGIC: &[u8; 8] = b"TAP_END\x00";

/// 64 MiB hard cap per record payload on read (prevents corrupted u32 OOM).
pub const MAX_RECORD_PAYLOAD: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TapHeader {
    pub format_version: u16,
    pub flags: u16,
    pub capture_start: f64,
    pub flow_count: u32,
    pub ext_header_len: u32,
    pub capture_target: String,
    pub ext_data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TapMeta {
    pub schema_version: u32,
    pub flow_fields_version: u32,
    pub parse_result_version: u32,
    pub fritap_version: String,
}

impl Default for TapMeta {
    fn default() -> Self {
        Self {
            schema_version: 1,
            flow_fields_version: FLOW_SCHEMA_VERSION,
            parse_result_version: 1,
            fritap_version: "2.6.5-fricap".to_string(),
        }
    }
}

#[derive(Default)]
struct BlobTable {
    blobs: Vec<Vec<u8>>,
    offset: usize,
    dedup: HashMap<Vec<u8>, (usize, usize)>,
}

impl BlobTable {
    fn register(&mut self, data: &[u8]) -> (usize, usize) {
        if data.is_empty() {
            return (self.offset, 0);
        }
        if let Some(&existing) = self.dedup.get(data) {
            return existing;
        }
        let pos = (self.offset, data.len());
        let owned = data.to_vec();
        self.offset += owned.len();
        self.dedup.insert(owned.clone(), pos);
        self.blobs.push(owned);
        pos
    }

    fn joined(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.offset);
        for b in self.blobs {
            out.extend_from_slice(&b);
        }
        out
    }
}

pub struct TapWriter {
    file: BufWriter<File>,
    capture_start: f64,
    capture_target: String,
    index: Vec<(String, u64)>,
    has_findings: bool,
    has_request_contexts: bool,
    offset: u64,
    finalized: bool,
}

impl TapWriter {
    pub fn create(path: impl AsRef<Path>, capture_target: &str, capture_start: f64) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("failed to create tap file {}", path.display()))?;
        let mut file = BufWriter::with_capacity(64 * 1024, raw_file);

        let header = encode_header(capture_start, 0, 0, capture_target, None);
        file.write_all(&header)?;
        let mut offset = header.len() as u64;

        let meta = encode_meta(&TapMeta::default());
        let meta_rec = encode_record(REC_META, &meta);
        file.write_all(&meta_rec)?;
        offset += meta_rec.len() as u64;

        Ok(Self {
            file,
            capture_start,
            capture_target: capture_target.to_string(),
            index: Vec::new(),
            has_findings: false,
            has_request_contexts: false,
            offset,
            finalized: false,
        })
    }

    pub fn write_keylog(&mut self, key_data: &str, timestamp: f64) -> Result<()> {
        let payload = serde_json::to_vec(&json!({
            "key_data": key_data,
            "timestamp": timestamp,
        }))?;
        self.write_raw_record(REC_KEYLOG, &payload)
    }

    pub fn write_flow(&mut self, flow: &Flow) -> Result<u64> {
        let rec_offset = self.offset;
        let payload = encode_flow(flow)?;
        self.write_raw_record(REC_FLOW, &payload)?;
        self.index.push((flow.flow_id.clone(), rec_offset));
        Ok(rec_offset)
    }

    pub fn write_findings(&mut self, flow_id: &str, findings: &[Finding]) -> Result<()> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut bounded = Vec::with_capacity(findings.len());
        for f in findings {
            let mut val = serde_json::to_value(f)?;
            if let Some(ev) = val.get_mut("evidence").and_then(Value::as_object_mut) {
                for (_, v) in ev.iter_mut() {
                    if let Some(s) = v.as_str() {
                        if s.len() > 512 {
                            let truncated: String = s.chars().take(512).collect();
                            *v = Value::String(format!("{truncated}…[truncated]"));
                        }
                    }
                }
            }
            bounded.push(val);
        }
        let payload = serde_json::to_vec(&json!({
            "flow_id": flow_id,
            "findings": bounded,
        }))?;
        self.write_raw_record(REC_FINDING, &payload)?;
        self.has_findings = true;
        Ok(())
    }

    pub fn write_request_context(&mut self, ctx: &RequestContextRecord) -> Result<()> {
        if ctx.req_id.is_empty() {
            return Ok(());
        }
        let payload = serde_json::to_vec(ctx)?;
        self.write_raw_record(REC_REQUEST_CONTEXT, &payload)?;
        self.has_request_contexts = true;
        Ok(())
    }

    fn write_raw_record(&mut self, rec_type: u8, payload: &[u8]) -> Result<()> {
        let rec = encode_record(rec_type, payload);
        self.file.write_all(&rec)?;
        self.offset += rec.len() as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        if self.finalized {
            return Ok(());
        }
        self.finalized = true;

        let entries: Vec<Value> = self
            .index
            .iter()
            .map(|(fid, off)| json!({"flow_id": fid, "offset": off}))
            .collect();
        let idx_payload = serde_json::to_vec(&json!({ "entries": entries }))?;
        let idx_offset = self.offset;
        self.write_raw_record(REC_FLOW_INDEX, &idx_payload)?;

        let mut footer = Vec::with_capacity(16);
        footer.extend_from_slice(FOOTER_MAGIC);
        footer.extend_from_slice(&idx_offset.to_le_bytes());
        self.file.write_all(&footer)?;
        self.offset += 16;

        let mut flags = FLAG_HAS_INDEX;
        if self.has_findings {
            flags |= FLAG_HAS_FINDINGS;
        }
        if self.has_request_contexts {
            flags |= FLAG_HAS_REQUEST_CONTEXTS;
        }
        let header = encode_header(
            self.capture_start,
            self.index.len() as u32,
            flags,
            &self.capture_target,
            None,
        );
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&header)?;
        self.file.flush()?;
        Ok(())
    }
}

impl Drop for TapWriter {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = self.finish();
        }
    }
}

pub fn encode_header(
    capture_start: f64,
    flow_count: u32,
    flags: u16,
    capture_target: &str,
    ext_data: Option<&Value>,
) -> Vec<u8> {
    let ext_bytes = ext_data
        .map(|v| serde_json::to_vec(v).unwrap_or_default())
        .unwrap_or_default();
    let mut out = Vec::with_capacity(64 + ext_bytes.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&capture_start.to_le_bytes());
    out.extend_from_slice(&flow_count.to_le_bytes());
    out.extend_from_slice(&(ext_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 8]); // reserved
    let mut target_buf = [0u8; 32];
    let mut len = 0;
    for ch in capture_target.chars() {
        let mut tmp = [0u8; 4];
        let s = ch.encode_utf8(&mut tmp);
        if len + s.len() > 32 {
            break;
        }
        target_buf[len..len + s.len()].copy_from_slice(s.as_bytes());
        len += s.len();
    }
    out.extend_from_slice(&target_buf);
    debug_assert_eq!(out.len(), 64);
    out.extend_from_slice(&ext_bytes);
    out
}

pub fn encode_record(rec_type: u8, payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(SYNC_MARKER);
    out.push(rec_type);
    out.push(0); // reserved u8
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved u16
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_meta(meta: &TapMeta) -> Vec<u8> {
    serde_json::to_vec(meta).unwrap_or_default()
}

fn encode_parse_result(pr: Option<&ParseResult>, blobs: &mut BlobTable, is_flow_main: bool) -> Value {
    let Some(p) = pr else {
        return Value::Null;
    };
    let (body_slice, body_from_chunks) = if p.body.is_empty() && is_flow_main {
        (&[][..], true)
    } else {
        (&p.body[..], false)
    };
    let (off, len) = blobs.register(body_slice);
    json!({
        "protocol": p.protocol,
        "method": p.method,
        "url": p.url,
        "host": p.host,
        "status_code": p.status_code,
        "status_text": p.status_text,
        "headers": p.headers,
        "body_blob_offset": off,
        "body_blob_len": len,
        "body_from_chunks": body_from_chunks,
        "body_size": p.body_size,
        "is_complete": p.is_complete,
        "is_request": p.is_request,
        "content_encoding": p.content_encoding,
        "content_type": p.content_type,
        "error": p.error,
        "stream_id": p.stream_id,
        "is_control_frame": p.is_control_frame,
    })
}

pub fn encode_flow(flow: &Flow) -> Result<Vec<u8>> {
    let mut blobs = BlobTable::default();
    let mut chunks_meta = Vec::with_capacity(flow.chunks.len());
    let mut total_size = 0usize;
    for c in &flow.chunks {
        let (off, ln) = blobs.register(&c.data);
        total_size += ln;
        let mut cm = json!({
            "direction": c.direction,
            "timestamp": c.timestamp,
            "function": c.function,
            "blob_offset": off,
            "blob_len": ln,
        });
        if let Some(sid) = c.stream_id {
            cm["stream_id"] = json!(sid);
        }
        chunks_meta.push(cm);
    }

    let state_str = match flow.state {
        FlowState::Active => "active",
        FlowState::Complete => "complete",
        FlowState::Incomplete => "incomplete",
    };

    let mut meta = serde_json::Map::new();
    meta.insert("_v".into(), json!(FLOW_SCHEMA_VERSION));
    meta.insert("flow_id".into(), json!(flow.flow_id));
    meta.insert("connection_id".into(), json!(flow.connection_id));
    meta.insert("src_addr".into(), json!(flow.src_addr));
    meta.insert("src_port".into(), json!(flow.src_port));
    meta.insert("dst_addr".into(), json!(flow.dst_addr));
    meta.insert("dst_port".into(), json!(flow.dst_port));
    meta.insert("ssl_session_id".into(), json!(flow.ssl_session_id));
    meta.insert("state".into(), json!(state_str));
    meta.insert("started".into(), json!(flow.started));
    meta.insert("ended".into(), json!(flow.ended));
    meta.insert("chunks".into(), Value::Array(chunks_meta));
    meta.insert(
        "request".into(),
        encode_parse_result(flow.request.as_ref(), &mut blobs, true),
    );
    meta.insert(
        "response".into(),
        encode_parse_result(flow.response.as_ref(), &mut blobs, true),
    );
    meta.insert(
        "ohttp_inner_request".into(),
        encode_parse_result(flow.ohttp_inner_request.as_ref(), &mut blobs, false),
    );
    meta.insert(
        "ohttp_inner_response".into(),
        encode_parse_result(flow.ohttp_inner_response.as_ref(), &mut blobs, false),
    );

    if !flow.detected_protocol.is_empty() {
        meta.insert("detected_protocol".into(), json!(flow.detected_protocol));
    }
    if flow.truncated {
        meta.insert("truncated".into(), json!(true));
    }
    if let Some(sid) = flow.stream_id {
        meta.insert("stream_id".into(), json!(sid));
    }
    if total_size > 0 {
        meta.insert("total_size".into(), json!(total_size));
    }
    if !flow.process_name.is_empty() {
        meta.insert("process_name".into(), json!(flow.process_name));
    }
    if !flow.package_name.is_empty() {
        meta.insert("package_name".into(), json!(flow.package_name));
    }
    if let Some(pid) = flow.pid {
        meta.insert("pid".into(), json!(pid));
    }
    if !flow.process_role.is_empty() {
        meta.insert("process_role".into(), json!(flow.process_role));
    }
    if let Some(ref sdk) = flow.sdk {
        meta.insert("sdk".into(), json!(sdk));
    }
    if let Some(ref cs) = flow.caller_stack {
        meta.insert("caller_stack".into(), serde_json::to_value(cs)?);
    }
    if let Some(ref attr) = flow.attribution {
        meta.insert("attribution".into(), serde_json::to_value(attr)?);
    }
    if let Some(ref tls) = flow.tls {
        meta.insert("tls".into(), serde_json::to_value(tls)?);
    }
    if !flow.hook_function.is_empty() {
        meta.insert("hook_function".into(), json!(flow.hook_function));
    }
    if !flow.tags.is_empty() {
        meta.insert("tags".into(), json!(flow.tags));
    }
    if !flow.notes.is_empty() {
        meta.insert("notes".into(), json!(flow.notes));
    }
    if !flow.transport.is_empty() && flow.transport != "tls" {
        meta.insert("transport".into(), json!(flow.transport));
    }
    if !flow.raw_layers.is_empty() {
        meta.insert("layers".into(), Value::Array(flow.raw_layers.clone()));
    }

    let meta_bytes = serde_json::to_vec(&meta)?;
    let blob_bytes = blobs.joined();
    let mut out = Vec::with_capacity(4 + meta_bytes.len() + blob_bytes.len());
    out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(&blob_bytes);
    Ok(out)
}

pub struct TapReader {
    raw_byte_len: usize,
    pub header: TapHeader,
    pub meta: TapMeta,
    pub flows: Vec<Flow>,
    pub keylogs: Vec<(f64, String)>,
    pub findings_by_flow: HashMap<String, Vec<Finding>>,
    pub request_contexts: Vec<RequestContextRecord>,
}

impl TapReader {
    /// Opens and decodes a `.tap` v1 file with CRC32 validation and sync-marker recovery.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut reader = BufReader::new(File::open(path.as_ref())?);
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        Self::from_bytes(data)
    }

    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        if data.len() < 64 {
            return Err(anyhow!("tap file too short (< 64 bytes)"));
        }
        if &data[0..4] != MAGIC {
            return Err(anyhow!("invalid tap magic header"));
        }
        let format_version = u16::from_le_bytes([data[4], data[5]]);
        if format_version > FORMAT_VERSION {
            return Err(anyhow!(
                "unsupported tap format version {format_version} > {FORMAT_VERSION}"
            ));
        }
        let flags = u16::from_le_bytes([data[6], data[7]]);
        let capture_start = f64::from_le_bytes(data[8..16].try_into()?);
        let flow_count = u32::from_le_bytes(data[16..20].try_into()?);
        let ext_header_len = u32::from_le_bytes(data[20..24].try_into()?);
        let target_raw = &data[32..64];
        let target_end = target_raw.iter().position(|&b| b == 0).unwrap_or(32);
        let capture_target = String::from_utf8_lossy(&target_raw[..target_end]).into_owned();

        let mut pos = 64usize;
        let ext_data = if ext_header_len > 0 && pos + ext_header_len as usize <= data.len() {
            let v = serde_json::from_slice(&data[pos..pos + ext_header_len as usize]).ok();
            pos += ext_header_len as usize;
            v
        } else {
            None
        };

        let header = TapHeader {
            format_version,
            flags,
            capture_start,
            flow_count,
            ext_header_len,
            capture_target,
            ext_data,
        };

        let mut meta = TapMeta::default();
        let mut flows = Vec::new();
        let mut keylogs = Vec::new();
        let mut findings_by_flow: HashMap<String, Vec<Finding>> = HashMap::new();
        let mut request_contexts = Vec::new();

        while pos + 16 <= data.len() {
            if &data[pos..pos + 4] != SYNC_MARKER {
                // Check for EOF footer
                if pos + 8 <= data.len() && &data[pos..pos + 8] == FOOTER_MAGIC {
                    break;
                }
                // Corruption recovery: scan forward for next sync marker
                if let Some(rel) = find_sync_marker(&data[pos + 1..]) {
                    pos = pos + 1 + rel;
                    continue;
                } else {
                    break;
                }
            }
            let rec_type = data[pos + 4];
            let payload_len = u32::from_le_bytes(data[pos + 8..pos + 12].try_into()?) as usize;
            let expected_crc = u32::from_le_bytes(data[pos + 12..pos + 16].try_into()?);
            pos += 16;

            if payload_len > MAX_RECORD_PAYLOAD || pos.saturating_add(payload_len) > data.len() {
                break;
            }
            let payload = &data[pos..pos + payload_len];
            pos += payload_len;

            if crc32fast::hash(payload) != expected_crc {
                continue; // skip corrupt record
            }

            match rec_type {
                REC_META => {
                    if let Ok(m) = serde_json::from_slice::<TapMeta>(payload) {
                        meta = m;
                    }
                }
                REC_KEYLOG => {
                    if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                        let kd = v.get("key_data").and_then(Value::as_str).unwrap_or("").to_string();
                        let ts = v.get("timestamp").and_then(Value::as_f64).unwrap_or(0.0);
                        if !kd.is_empty() {
                            keylogs.push((ts, kd));
                        }
                    }
                }
                REC_FLOW => {
                    if let Ok(flow) = decode_flow(payload) {
                        flows.push(flow);
                    }
                }
                REC_FINDING => {
                    if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                        let fid = v.get("flow_id").and_then(Value::as_str).unwrap_or("").to_string();
                        if let Some(arr) = v.get("findings").and_then(Value::as_array) {
                            let list: Vec<Finding> = arr
                                .iter()
                                .filter_map(|item| serde_json::from_value(item.clone()).ok())
                                .collect();
                            if !list.is_empty() {
                                findings_by_flow.entry(fid).or_default().extend(list);
                            }
                        }
                    }
                }
                REC_REQUEST_CONTEXT => {
                    if let Ok(ctx) = serde_json::from_slice::<RequestContextRecord>(payload) {
                        request_contexts.push(ctx);
                    }
                }
                REC_FLOW_INDEX => {
                    // Index consumed optionally; flows are already collected in linear order.
                }
                _ => {}
            }
        }

        // Attach finding counts & max severities onto decoded flows
        for flow in &mut flows {
            if let Some(list) = findings_by_flow.get(&flow.flow_id) {
                flow.finding_count = list.len();
                flow.max_severity = list.iter().map(|f| f.severity).min_by_key(Severity::rank);
            }
        }

        Ok(Self {
            raw_byte_len: data.len(),
            header,
            meta,
            flows,
            keylogs,
            findings_by_flow,
            request_contexts,
        })
    }

    pub fn raw_len(&self) -> usize {
        self.raw_byte_len
    }
}

fn find_sync_marker(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|w| w == SYNC_MARKER)
}

fn decode_parse_result(val: Option<&Value>, blob_base: &[u8]) -> Option<ParseResult> {
    let obj = val?.as_object()?;
    let off = obj.get("body_blob_offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let len = obj.get("body_blob_len").and_then(Value::as_u64).unwrap_or(0) as usize;
    let body = if len > 0 && off.saturating_add(len) <= blob_base.len() {
        Bytes::copy_from_slice(&blob_base[off..off + len])
    } else {
        Bytes::new()
    };
    let mut headers = std::collections::BTreeMap::new();
    if let Some(hm) = obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hm {
            if let Some(s) = v.as_str() {
                headers.insert(k.clone(), s.to_string());
            } else {
                headers.insert(k.clone(), v.to_string());
            }
        }
    }
    Some(ParseResult {
        protocol: obj.get("protocol").and_then(Value::as_str).unwrap_or("unknown").to_string(),
        method: obj.get("method").and_then(Value::as_str).unwrap_or("").to_string(),
        url: obj.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
        host: obj.get("host").and_then(Value::as_str).unwrap_or("").to_string(),
        status_code: obj.get("status_code").and_then(Value::as_u64).unwrap_or(0) as u16,
        status_text: obj.get("status_text").and_then(Value::as_str).unwrap_or("").to_string(),
        headers,
        body,
        body_size: obj.get("body_size").and_then(Value::as_u64).unwrap_or(0) as usize,
        is_complete: obj.get("is_complete").and_then(Value::as_bool).unwrap_or(false),
        is_request: obj.get("is_request").and_then(Value::as_bool).unwrap_or(false),
        content_encoding: obj.get("content_encoding").and_then(Value::as_str).unwrap_or("").to_string(),
        content_type: obj.get("content_type").and_then(Value::as_str).unwrap_or("").to_string(),
        error: obj.get("error").and_then(Value::as_str).unwrap_or("").to_string(),
        stream_id: obj.get("stream_id").and_then(Value::as_u64).unwrap_or(0),
        is_control_frame: obj.get("is_control_frame").and_then(Value::as_bool).unwrap_or(false),
        body_from_chunks: obj.get("body_from_chunks").and_then(Value::as_bool).unwrap_or(false),
    })
}

pub fn decode_flow(payload: &[u8]) -> Result<Flow> {
    if payload.len() < 4 {
        return Err(anyhow!("flow payload too short"));
    }
    let meta_len = u32::from_le_bytes(payload[0..4].try_into()?) as usize;
    if 4 + meta_len > payload.len() {
        return Err(anyhow!("flow meta_len out of bounds"));
    }
    let meta: Value = serde_json::from_slice(&payload[4..4 + meta_len])?;
    let blob_base = &payload[4 + meta_len..];

    let mut chunks = Vec::new();
    if let Some(arr) = meta.get("chunks").and_then(Value::as_array) {
        for cm in arr {
            let off = cm.get("blob_offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let len = cm.get("blob_len").and_then(Value::as_u64).unwrap_or(0) as usize;
            let data = if len > 0 && off.saturating_add(len) <= blob_base.len() {
                Bytes::copy_from_slice(&blob_base[off..off + len])
            } else {
                Bytes::new()
            };
            chunks.push(FlowChunk {
                direction: cm.get("direction").and_then(Value::as_str).unwrap_or("read").to_string(),
                timestamp: cm.get("timestamp").and_then(Value::as_f64).unwrap_or(0.0),
                function: cm.get("function").and_then(Value::as_str).unwrap_or("").to_string(),
                stream_id: cm.get("stream_id").and_then(Value::as_u64),
                data,
            });
        }
    }

    let state = match meta.get("state").and_then(Value::as_str).unwrap_or("complete") {
        "active" => FlowState::Active,
        "incomplete" => FlowState::Incomplete,
        _ => FlowState::Complete,
    };

    let caller_stack = meta.get("caller_stack").and_then(|v| {
        serde_json::from_value::<FlowCallerStack>(v.clone()).ok().or_else(|| {
            Some(FlowCallerStack {
                transport_module: v.get("transport_module").and_then(Value::as_str).unwrap_or("").into(),
                thread_name: v.get("thread_name").and_then(Value::as_str).unwrap_or("").into(),
                tid: v.get("tid").and_then(Value::as_u64),
                pid: v.get("pid").and_then(Value::as_u64).map(|x| x as u32),
                native_frames: v
                    .get("native_frames")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|item| serde_json::from_value::<FlowCallerFrame>(item.clone()).ok())
                            .collect()
                    })
                    .unwrap_or_default(),
                java_frames: Vec::new(),
            })
        })
    });

    Ok(Flow {
        flow_id: meta.get("flow_id").and_then(Value::as_str).unwrap_or("").to_string(),
        connection_id: meta.get("connection_id").and_then(Value::as_str).unwrap_or("").to_string(),
        src_addr: meta.get("src_addr").and_then(Value::as_str).unwrap_or("").to_string(),
        src_port: meta.get("src_port").and_then(Value::as_u64).unwrap_or(0) as u16,
        dst_addr: meta.get("dst_addr").and_then(Value::as_str).unwrap_or("").to_string(),
        dst_port: meta.get("dst_port").and_then(Value::as_u64).unwrap_or(0) as u16,
        ssl_session_id: meta.get("ssl_session_id").and_then(Value::as_str).unwrap_or("").to_string(),
        client_random: String::new(),
        state,
        started: meta.get("started").and_then(Value::as_f64).unwrap_or(0.0),
        ended: meta.get("ended").and_then(Value::as_f64).unwrap_or(0.0),
        transport: meta.get("transport").and_then(Value::as_str).unwrap_or("tls").to_string(),
        detected_protocol: meta.get("detected_protocol").and_then(Value::as_str).unwrap_or("").to_string(),
        stream_id: meta.get("stream_id").and_then(Value::as_u64),
        truncated: meta.get("truncated").and_then(Value::as_bool).unwrap_or(false),
        chunks,
        request: decode_parse_result(meta.get("request"), blob_base),
        response: decode_parse_result(meta.get("response"), blob_base),
        ohttp_inner_request: decode_parse_result(meta.get("ohttp_inner_request"), blob_base),
        ohttp_inner_response: decode_parse_result(meta.get("ohttp_inner_response"), blob_base),
        process_name: meta.get("process_name").and_then(Value::as_str).unwrap_or("").to_string(),
        package_name: meta.get("package_name").and_then(Value::as_str).unwrap_or("").to_string(),
        pid: meta.get("pid").and_then(Value::as_u64).map(|x| x as u32),
        process_role: meta.get("process_role").and_then(Value::as_str).unwrap_or("").to_string(),
        sdk: meta.get("sdk").and_then(Value::as_str).map(String::from),
        caller_stack,
        attribution: meta.get("attribution").and_then(|v| serde_json::from_value(v.clone()).ok()),
        tls: meta.get("tls").and_then(|v| serde_json::from_value::<TlsMetadata>(v.clone()).ok()),
        hook_function: meta.get("hook_function").and_then(Value::as_str).unwrap_or("").to_string(),
        tags: meta
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        notes: meta.get("notes").and_then(Value::as_str).unwrap_or("").to_string(),
        phase: None,
        finding_count: 0,
        max_severity: None,
        ws_frames: Vec::new(),
        raw_layers: meta
            .get("layers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn tap_roundtrip_and_header_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.tap");
        {
            let mut w = TapWriter::create(&path, "com.example.app", 1700000000.5).unwrap();
            w.write_keylog("CLIENT_RANDOM aabb ccdd", 1700000000.6).unwrap();
            let flow = Flow {
                flow_id: "flow-1".into(),
                connection_id: "conn-1".into(),
                src_addr: "10.0.2.16".into(),
                src_port: 54321,
                dst_addr: "93.184.216.34".into(),
                dst_port: 443,
                state: FlowState::Complete,
                started: 1700000001.0,
                ended: 1700000001.5,
                transport: "tls".into(),
                detected_protocol: "HTTP/1.1".into(),
                chunks: vec![FlowChunk {
                    direction: "write".into(),
                    timestamp: 1700000001.0,
                    function: "SSL_write".into(),
                    stream_id: None,
                    data: Bytes::from_static(b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"),
                }],
                request: Some(ParseResult {
                    protocol: "HTTP/1.1".into(),
                    method: "GET".into(),
                    url: "https://example.com/hello".into(),
                    host: "example.com".into(),
                    headers: BTreeMap::from([("host".into(), "example.com".into())]),
                    body: Bytes::new(),
                    is_complete: true,
                    is_request: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            w.write_flow(&flow).unwrap();
            w.write_findings(
                "flow-1",
                &[Finding {
                    severity: Severity::High,
                    title: "Test finding".into(),
                    description: "Found secret".into(),
                    source: "credentials".into(),
                    flow_id: "flow-1".into(),
                    confidence: 0.9,
                    timestamp: 1700000001.5,
                    evidence: Default::default(),
                    metadata: Default::default(),
                }],
            )
            .unwrap();
            w.finish().unwrap();
        }

        let reader = TapReader::open(&path).unwrap();
        assert_eq!(reader.header.format_version, 1);
        assert_eq!(reader.header.flow_count, 1);
        assert_eq!(reader.header.capture_target, "com.example.app");
        assert_ne!(reader.header.flags & FLAG_HAS_INDEX, 0);
        assert_ne!(reader.header.flags & FLAG_HAS_FINDINGS, 0);
        assert_eq!(reader.keylogs.len(), 1);
        assert_eq!(reader.flows.len(), 1);
        assert_eq!(reader.flows[0].flow_id, "flow-1");
        assert_eq!(reader.flows[0].finding_count, 1);
        assert_eq!(reader.flows[0].max_severity, Some(Severity::High));
        assert_eq!(
            &reader.flows[0].chunks[0].data[..],
            b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
    }
}
