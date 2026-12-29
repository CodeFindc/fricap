use bytes::Bytes;
use std::collections::BTreeMap;

use crate::decompress::decompress_body;
use crate::models::ParseResult;

pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone)]
pub struct H2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Bytes,
}

#[derive(Debug, Clone, Default)]
pub struct H2StreamState {
    pub stream_id: u32,
    pub req_headers: BTreeMap<String, String>,
    pub req_body: Vec<u8>,
    pub resp_headers: BTreeMap<String, String>,
    pub resp_body: Vec<u8>,
    pub req_end: bool,
    pub resp_end: bool,
}

/// Checks if a byte buffer begins with the HTTP/2 connection preface or a valid H2 frame header.
pub fn looks_like_http2(raw: &[u8]) -> bool {
    if raw.starts_with(H2_PREFACE) {
        return true;
    }
    if raw.len() < 9 {
        return false;
    }
    let len = ((raw[0] as usize) << 16) | ((raw[1] as usize) << 8) | (raw[2] as usize);
    let ftype = raw[3];
    // Reject absurd frame lengths and unknown types for heuristic checks.
    ftype <= 0x09 && len <= 16 * 1024 * 1024 && (ftype == 0x04 && raw[4] & 0xFE == 0 || ftype == 0x01 || ftype == 0x00)
}

/// Parses sequential complete HTTP/2 frames from a direction stream buffer,
/// returning `(frames, bytes_consumed)`.
pub fn parse_h2_frames_consumed(raw: &[u8], skip_preface: bool) -> (Vec<H2Frame>, usize) {
    let mut pos = 0;
    if skip_preface && raw.starts_with(H2_PREFACE) {
        pos = H2_PREFACE.len();
    }
    let mut frames = Vec::new();
    while pos + 9 <= raw.len() {
        let len = ((raw[pos] as usize) << 16) | ((raw[pos + 1] as usize) << 8) | (raw[pos + 2] as usize);
        let frame_type = raw[pos + 3];
        let flags = raw[pos + 4];
        let stream_id = u32::from_be_bytes([
            raw[pos + 5] & 0x7F,
            raw[pos + 6],
            raw[pos + 7],
            raw[pos + 8],
        ]);
        if frame_type > 0x09 || len > 16 * 1024 * 1024 {
            break;
        }
        let end = pos + 9 + len;
        if end > raw.len() {
            break;
        }
        frames.push(H2Frame {
            frame_type,
            flags,
            stream_id,
            payload: Bytes::copy_from_slice(&raw[pos + 9..end]),
        });
        pos = end;
    }
    (frames, pos)
}

/// Parses sequential HTTP/2 frames from a direction stream buffer.
pub fn parse_h2_frames(raw: &[u8]) -> Vec<H2Frame> {
    parse_h2_frames_consumed(raw, true).0
}

/// Stateful per-connection HTTP/2 decoder using HPACK dynamic tables per direction.
pub struct H2Decoder {
    req_hpack: hpack::Decoder<'static>,
    resp_hpack: hpack::Decoder<'static>,
    write_preface_checked: bool,
    read_preface_checked: bool,
    pending_headers_req: BTreeMap<u32, Vec<u8>>,
    pending_headers_resp: BTreeMap<u32, Vec<u8>>,
    pub streams: BTreeMap<u32, H2StreamState>,
}

impl Default for H2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl H2Decoder {
    pub fn new() -> Self {
        Self {
            req_hpack: hpack::Decoder::new(),
            resp_hpack: hpack::Decoder::new(),
            write_preface_checked: false,
            read_preface_checked: false,
            pending_headers_req: BTreeMap::new(),
            pending_headers_resp: BTreeMap::new(),
            streams: BTreeMap::new(),
        }
    }

    /// Incrementally consumes complete HTTP/2 frames from `buf` (draining parsed bytes)
    /// so each frame is decoded exactly once without corrupting HPACK tables or
    /// duplicating DATA payloads.
    pub fn feed_incremental(&mut self, buf: &mut Vec<u8>, is_write: bool) -> Vec<u32> {
        let skip_preface = if is_write {
            if !self.write_preface_checked {
                if buf.len() >= H2_PREFACE.len() {
                    self.write_preface_checked = true;
                    true
                } else if H2_PREFACE.starts_with(buf) {
                    // Partial client preface; wait for remaining bytes.
                    return Vec::new();
                } else {
                    self.write_preface_checked = true;
                    false
                }
            } else {
                false
            }
        } else if !self.read_preface_checked {
            self.read_preface_checked = true;
            true
        } else {
            false
        };

        let (frames, consumed) = parse_h2_frames_consumed(buf, skip_preface);
        if consumed > 0 {
            buf.drain(..consumed);
        }
        self.process_frames(frames, is_write)
    }

    /// Feeds a complete slice of HTTP/2 frames for a given direction (`is_write == true` for client->server).
    pub fn feed(&mut self, raw: &[u8], is_write: bool) -> Vec<u32> {
        let (frames, _) = parse_h2_frames_consumed(raw, true);
        self.process_frames(frames, is_write)
    }

    fn process_frames(&mut self, frames: Vec<H2Frame>, is_write: bool) -> Vec<u32> {
        let mut touched = Vec::new();

        for f in frames {
            if f.stream_id == 0 {
                continue;
            }
            let st = self.streams.entry(f.stream_id).or_insert_with(|| H2StreamState {
                stream_id: f.stream_id,
                ..Default::default()
            });

            match f.frame_type {
                // DATA
                0x00 => {
                    let slice = strip_padding(&f.payload, f.flags);
                    if is_write {
                        if st.req_body.len() + slice.len() <= 8 * 1024 * 1024 {
                            st.req_body.extend_from_slice(slice);
                        }
                        if f.flags & 0x01 != 0 {
                            st.req_end = true;
                        }
                    } else {
                        if st.resp_body.len() + slice.len() <= 8 * 1024 * 1024 {
                            st.resp_body.extend_from_slice(slice);
                        }
                        if f.flags & 0x01 != 0 {
                            st.resp_end = true;
                        }
                    }
                    touched.push(f.stream_id);
                }
                // HEADERS
                0x01 => {
                    let mut slice = strip_padding(&f.payload, f.flags);
                    // PRIORITY flag (0x20): skip 5 bytes (exclusive/dependency + weight)
                    if f.flags & 0x20 != 0 && slice.len() >= 5 {
                        slice = &slice[5..];
                    }
                    if f.flags & 0x01 != 0 {
                        if is_write {
                            st.req_end = true;
                        } else {
                            st.resp_end = true;
                        }
                    }
                    let pending = if is_write {
                        &mut self.pending_headers_req
                    } else {
                        &mut self.pending_headers_resp
                    };
                    let buf = pending.entry(f.stream_id).or_default();
                    buf.extend_from_slice(slice);
                    if f.flags & 0x04 != 0 {
                        // END_HEADERS
                        let block = pending.remove(&f.stream_id).unwrap_or_default();
                        self.decode_header_block(f.stream_id, &block, is_write);
                    }
                    touched.push(f.stream_id);
                }
                // CONTINUATION
                0x09 => {
                    let pending = if is_write {
                        &mut self.pending_headers_req
                    } else {
                        &mut self.pending_headers_resp
                    };
                    let buf = pending.entry(f.stream_id).or_default();
                    buf.extend_from_slice(&f.payload);
                    if f.flags & 0x04 != 0 {
                        let block = pending.remove(&f.stream_id).unwrap_or_default();
                        self.decode_header_block(f.stream_id, &block, is_write);
                    }
                    touched.push(f.stream_id);
                }
                _ => {}
            }
        }
        touched.sort_unstable();
        touched.dedup();
        touched
    }

    fn decode_header_block(&mut self, stream_id: u32, block: &[u8], is_write: bool) {
        let decoder = if is_write {
            &mut self.req_hpack
        } else {
            &mut self.resp_hpack
        };
        let Ok(list) = decoder.decode(block) else {
            return;
        };
        if let Some(st) = self.streams.get_mut(&stream_id) {
            let target = if is_write {
                &mut st.req_headers
            } else {
                &mut st.resp_headers
            };
            for (k, v) in list {
                let key = String::from_utf8_lossy(&k).to_ascii_lowercase();
                let val = String::from_utf8_lossy(&v).into_owned();
                target
                    .entry(key)
                    .and_modify(|e| {
                        e.push_str(", ");
                        e.push_str(&val);
                    })
                    .or_insert(val);
            }
        }
    }

    pub fn build_parse_results(st: &H2StreamState) -> (Option<ParseResult>, Option<ParseResult>) {
        let req = if !st.req_headers.is_empty() || !st.req_body.is_empty() {
            let method = st.req_headers.get(":method").cloned().unwrap_or_default();
            let scheme = st
                .req_headers
                .get(":scheme")
                .cloned()
                .unwrap_or_else(|| "https".to_string());
            let host = st
                .req_headers
                .get(":authority")
                .or_else(|| st.req_headers.get("host"))
                .cloned()
                .unwrap_or_default();
            let path = st.req_headers.get(":path").cloned().unwrap_or_default();
            let url = if !host.is_empty() && !path.is_empty() {
                format!("{scheme}://{host}{path}")
            } else {
                path
            };
            let content_type = st
                .req_headers
                .get("content-type")
                .cloned()
                .unwrap_or_default();
            let content_encoding = st
                .req_headers
                .get("content-encoding")
                .cloned()
                .unwrap_or_default();
            let (body, _) = decompress_body(&st.req_body, &content_encoding);
            let body_size = body.len();
            let protocol = if content_type.to_ascii_lowercase().contains("grpc") {
                "gRPC".to_string()
            } else {
                "HTTP/2".to_string()
            };
            Some(ParseResult {
                protocol,
                method,
                url,
                host,
                status_code: 0,
                status_text: String::new(),
                headers: st.req_headers.clone(),
                body,
                body_size,
                is_complete: st.req_end,
                is_request: true,
                content_encoding,
                content_type,
                error: String::new(),
                stream_id: st.stream_id as u64,
                is_control_frame: false,
                body_from_chunks: false,
            })
        } else {
            None
        };

        let resp = if !st.resp_headers.is_empty() || !st.resp_body.is_empty() {
            let status_code = st
                .resp_headers
                .get(":status")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let content_type = st
                .resp_headers
                .get("content-type")
                .cloned()
                .unwrap_or_default();
            let content_encoding = st
                .resp_headers
                .get("content-encoding")
                .cloned()
                .unwrap_or_default();
            let (body, _) = decompress_body(&st.resp_body, &content_encoding);
            let body_size = body.len();
            let protocol = if content_type.to_ascii_lowercase().contains("grpc") {
                "gRPC".to_string()
            } else {
                "HTTP/2".to_string()
            };
            Some(ParseResult {
                protocol,
                method: String::new(),
                url: String::new(),
                host: String::new(),
                status_code,
                status_text: String::new(),
                headers: st.resp_headers.clone(),
                body,
                body_size,
                is_complete: st.resp_end,
                is_request: false,
                content_encoding,
                content_type,
                error: String::new(),
                stream_id: st.stream_id as u64,
                is_control_frame: false,
                body_from_chunks: false,
            })
        } else {
            None
        };

        (req, resp)
    }
}

fn strip_padding(payload: &[u8], flags: u8) -> &[u8] {
    if flags & 0x08 != 0 && !payload.is_empty() {
        let pad_len = payload[0] as usize;
        if 1 + pad_len <= payload.len() {
            return &payload[1..payload.len() - pad_len];
        }
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_h2_headers_and_data() {
        let mut enc = hpack::Encoder::new();
        let hdrs: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"grpc.example.com"),
            (b":path", b"/pkg.Svc/Call"),
            (b"content-type", b"application/grpc"),
        ];
        let encoded = enc.encode(hdrs);

        let mut buf = Vec::from(H2_PREFACE);
        // HEADERS frame on stream 1 with END_HEADERS (0x04)
        let len = encoded.len();
        buf.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, 0x01, 0x04]);
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&encoded);
        // DATA frame on stream 1 with END_STREAM (0x01)
        let body = b"\x00\x00\x00\x00\x02\x08\x01";
        buf.extend_from_slice(&[0, 0, body.len() as u8, 0x00, 0x01]);
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(body);

        let mut dec = H2Decoder::new();
        let ids = dec.feed(&buf, true);
        assert_eq!(ids, vec![1]);
        let st = dec.streams.get(&1).unwrap();
        let (req, _) = H2Decoder::build_parse_results(st);
        let req = req.unwrap();
        assert_eq!(req.protocol, "gRPC");
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://grpc.example.com/pkg.Svc/Call");
        assert!(req.is_complete);
        assert_eq!(req.body_size, 7);
    }

    #[test]
    fn incremental_h2_feed_does_not_duplicate_data() {
        let mut enc = hpack::Encoder::new();
        let encoded = enc.encode(vec![
            (&b":method"[..], &b"POST"[..]),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/upload"),
        ]);

        let mut wire = Vec::from(H2_PREFACE);
        let len = encoded.len();
        wire.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, 0x01, 0x04]);
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(&encoded);
        // Two DATA frames on stream 1
        wire.extend_from_slice(&[0, 0, 5, 0x00, 0x00]);
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(b"hello");
        wire.extend_from_slice(&[0, 0, 6, 0x00, 0x01]);
        wire.extend_from_slice(&1u32.to_be_bytes());
        wire.extend_from_slice(b" world");

        let mut dec = H2Decoder::new();
        let mut buf = Vec::new();
        // Feed 7 bytes at a time across frame boundaries
        for chunk in wire.chunks(7) {
            buf.extend_from_slice(chunk);
            dec.feed_incremental(&mut buf, true);
        }
        assert!(buf.is_empty());
        let st = dec.streams.get(&1).unwrap();
        assert_eq!(st.req_body, b"hello world");
        assert!(st.req_end);
    }
}
