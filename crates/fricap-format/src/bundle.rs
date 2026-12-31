use std::io::Write;

use anyhow::{anyhow, Result};
use base64::Engine;
use flate2::{write::DeflateEncoder, Compression};
use serde_json::{json, Value};

use fricap_proto::{Finding, Flow};

/// Minimal, standards-compliant pure-Rust ZIP archive writer (Deflate + CRC32 + UTF-8 filenames).
/// Uses only `crc32fast` and `flate2` so zero extra crates are pulled in.
pub struct SimpleZipWriter {
    buf: Vec<u8>,
    entries: Vec<ZipCentralEntry>,
}

struct ZipCentralEntry {
    name: Vec<u8>,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    method: u16,
    local_header_offset: u32,
}

impl SimpleZipWriter {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            entries: Vec::new(),
        }
    }

    pub fn add_file(&mut self, name: &str, data: &[u8]) -> Result<()> {
        if self.entries.len() >= u16::MAX as usize {
            return Err(anyhow!("ZIP 文件条目数超过 65535 上限"));
        }
        let clean_name = name.trim_start_matches('/').replace('\\', "/");
        let name_bytes = clean_name.as_bytes().to_vec();
        if name_bytes.len() > u16::MAX as usize {
            return Err(anyhow!("ZIP 文件名过长"));
        }
        let uncompressed_size = u32::try_from(data.len())
            .map_err(|_| anyhow!("单个导出文件超过 ZIP32 4 GiB 上限: {clean_name}"))?;
        let crc = crc32fast::hash(data);

        // Compress with raw Deflate (method 8); fall back to Stored (method 0) if compression doesn't shrink.
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let deflated = encoder.finish()?;

        let (method, payload): (u16, &[u8]) = if deflated.len() < data.len() {
            (8, &deflated)
        } else {
            (0, data)
        };
        let compressed_size = u32::try_from(payload.len())
            .map_err(|_| anyhow!("压缩后文件超过 ZIP32 4 GiB 上限: {clean_name}"))?;
        let local_offset = u32::try_from(self.buf.len())
            .map_err(|_| anyhow!("ZIP 归档总大小超过 4 GiB 上限，请改用单会话分别导出"))?;
        if (self.buf.len() as u64) + 30 + (name_bytes.len() as u64) + (payload.len() as u64)
            > u32::MAX as u64
        {
            return Err(anyhow!("ZIP 归档总大小超过 4 GiB 上限，请改用单会话分别导出"));
        }

        // Local file header (30 bytes + filename)
        // General purpose bit flag 0x0800 = UTF-8 filename encoding
        self.buf.extend_from_slice(&0x04034b50u32.to_le_bytes());
        self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        self.buf.extend_from_slice(&method.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        self.buf.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        self.buf.extend_from_slice(&crc.to_le_bytes());
        self.buf.extend_from_slice(&compressed_size.to_le_bytes());
        self.buf.extend_from_slice(&uncompressed_size.to_le_bytes());
        self.buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buf.extend_from_slice(&name_bytes);
        self.buf.extend_from_slice(payload);

        self.entries.push(ZipCentralEntry {
            name: name_bytes,
            crc32: crc,
            compressed_size,
            uncompressed_size,
            method,
            local_header_offset: local_offset,
        });
        Ok(())
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn finish(mut self) -> Vec<u8> {
        let cd_offset = self.buf.len() as u32;
        for e in &self.entries {
            self.buf.extend_from_slice(&0x02014b50u32.to_le_bytes());
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version made by
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            self.buf.extend_from_slice(&e.method.to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            self.buf.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
            self.buf.extend_from_slice(&e.crc32.to_le_bytes());
            self.buf.extend_from_slice(&e.compressed_size.to_le_bytes());
            self.buf.extend_from_slice(&e.uncompressed_size.to_le_bytes());
            self.buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk start
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.buf.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            self.buf.extend_from_slice(&e.local_header_offset.to_le_bytes());
            self.buf.extend_from_slice(&e.name);
        }
        let cd_size = (self.buf.len() as u32) - cd_offset;
        let count = self.entries.len() as u16;

        // End of Central Directory (22 bytes)
        self.buf.extend_from_slice(&0x06054b50u32.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&cd_size.to_le_bytes());
        self.buf.extend_from_slice(&cd_offset.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
        self.buf
    }
}

impl Default for SimpleZipWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Serializes a single flow with full headers, decoded text + base64 request/response bodies,
/// raw chunks (hex + text preview), TLS metadata, attribution, caller stack, and WS frames.
pub fn flow_to_full_json(flow: &Flow, flow_ref: Option<&str>, findings: &[Finding]) -> Value {
    let b64 = base64::engine::general_purpose::STANDARD;

    let req_val = flow.request.as_ref().map(|r| {
        let body_text = std::str::from_utf8(&r.body).ok().map(|s| s.to_string());
        let body_json = body_text
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        json!({
            "protocol": r.protocol,
            "method": r.method,
            "url": r.url,
            "host": r.host,
            "content_type": r.content_type,
            "headers": r.headers,
            "body_size": r.body.len(),
            "body_text": body_text,
            "body_json": body_json,
            "body_base64": if r.body.is_empty() { Value::Null } else { json!(b64.encode(&r.body)) },
        })
    });

    let resp_val = flow.response.as_ref().map(|r| {
        let body_text = std::str::from_utf8(&r.body).ok().map(|s| s.to_string());
        let body_json = body_text
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        json!({
            "protocol": r.protocol,
            "status_code": r.status_code,
            "status_text": r.status_text,
            "content_type": r.content_type,
            "headers": r.headers,
            "body_size": r.body.len(),
            "body_text": body_text,
            "body_json": body_json,
            "body_base64": if r.body.is_empty() { Value::Null } else { json!(b64.encode(&r.body)) },
        })
    });

    let chunks_val: Vec<Value> = flow
        .chunks
        .iter()
        .map(|c| {
            let preview_len = c.data.len().min(4096);
            json!({
                "direction": c.direction,
                "timestamp": c.timestamp,
                "function": c.function,
                "stream_id": c.stream_id,
                "size": c.data.len(),
                "data_hex": hex::encode(&c.data[..preview_len]),
                "data_base64": b64.encode(&c.data),
                "truncated_hex": c.data.len() > preview_len,
            })
        })
        .collect();

    json!({
        "flow_ref": flow_ref,
        "flow_id": flow.flow_id,
        "connection_id": flow.connection_id,
        "package_name": flow.package_name,
        "src_addr": flow.src_addr,
        "src_port": flow.src_port,
        "dst_addr": flow.dst_addr,
        "dst_port": flow.dst_port,
        "transport": flow.transport,
        "detected_protocol": flow.detected_protocol,
        "started": flow.started,
        "ended": flow.ended,
        "duration_ms": ((flow.ended - flow.started).max(0.0)) * 1000.0,
        "total_bytes": flow.total_bytes(),
        "phase": flow.phase,
        "tls": flow.tls,
        "attribution": flow.attribution,
        "caller_stack": flow.caller_stack,
        "request": req_val,
        "response": resp_val,
        "ws_frames": flow.ws_frames,
        "chunks": chunks_val,
        "findings": findings,
    })
}

/// Builds a standalone shell script containing every HTTP/HTTPS request as a `curl` command.
pub fn export_curl_script(flows: &[Flow]) -> String {
    let mut out = String::from("#!/usr/bin/env sh\n# Generated by friCap — Captured HTTP/HTTPS requests\n\n");
    let mut count = 0usize;
    for (idx, flow) in flows.iter().enumerate() {
        let Some(ref req) = flow.request else {
            continue;
        };
        if req.url.is_empty() {
            continue;
        }
        count += 1;
        let status = flow.response.as_ref().map(|r| r.status_code).unwrap_or(0);
        out.push_str(&format!(
            "# [f{}] {} {} -> HTTP {}\n",
            idx + 1,
            req.method,
            req.url,
            status
        ));
        let mut parts = vec![format!(
            "curl -sS -i -X {} '{}'",
            req.method,
            req.url.replace('\'', "'\\''")
        )];
        for (k, v) in &req.headers {
            if k.starts_with(':')
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            parts.push(format!("-H '{}: {}'", k, v.replace('\'', "'\\''")));
        }
        if !req.body.is_empty() {
            if let Ok(text) = std::str::from_utf8(&req.body) {
                if text.len() <= 65536 {
                    parts.push(format!("--data-raw '{}'", text.replace('\'', "'\\''")));
                } else {
                    parts.push(format!("# (body truncated: {} bytes)", req.body.len()));
                }
            } else {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&req.body);
                if b64.len() <= 65536 {
                    out.push_str(&format!("printf '%s' '{}' | base64 -d | \\\n  ", b64));
                    parts.push("--data-binary @-".to_string());
                } else {
                    parts.push(format!("# (binary body omitted: {} bytes)", req.body.len()));
                }
            }
        }
        out.push_str(&parts.join(" \\\n  "));
        out.push_str("\n\n");
    }
    if count == 0 {
        out.push_str("# (No HTTP/HTTPS requests captured in this session)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_writer_creates_valid_archive() {
        let mut zw = SimpleZipWriter::new();
        zw.add_file("hello.txt", b"hello world hello world hello world").unwrap();
        zw.add_file("sub/中文.json", br#"{"ok":true}"#).unwrap();
        let bytes = zw.finish();
        assert_eq!(&bytes[0..4], &0x04034b50u32.to_le_bytes());
        assert!(bytes.len() > 60);
    }
}
