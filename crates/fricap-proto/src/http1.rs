use bytes::Bytes;
use std::collections::BTreeMap;

use crate::decompress::decompress_body;
use crate::models::ParseResult;

/// Parses an HTTP/1.x request from raw bytes, returning `(ParseResult, consumed_bytes)`
/// where `consumed_bytes > 0` once the full message has been received.
pub fn parse_http1_request_with_consumed(raw: &[u8]) -> Option<(ParseResult, usize)> {
    let mut headers_buf = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers_buf);
    let status = req.parse(raw).ok()?;
    let header_end = match status {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return None,
    };

    let method = req.method?.to_string();
    let path = req.path?.to_string();
    let ver = if req.version.unwrap_or(1) == 0 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for h in req.headers.iter() {
        let k = h.name.trim().to_ascii_lowercase();
        let v = String::from_utf8_lossy(h.value).trim().to_string();
        if let Some(existing) = headers.get_mut(&k) {
            existing.push_str(", ");
            existing.push_str(&v);
        } else {
            headers.insert(k, v);
        }
    }

    let host = headers.get("host").cloned().unwrap_or_default();
    let url = if path.starts_with("http://") || path.starts_with("https://") || host.is_empty() {
        path
    } else {
        format!("https://{host}{path}")
    };
    let content_type = headers.get("content-type").cloned().unwrap_or_default();
    let content_encoding = headers.get("content-encoding").cloned().unwrap_or_default();
    let transfer_encoding = headers
        .get("transfer-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let content_length = headers.get("content-length").and_then(|s| s.parse::<usize>().ok());

    let raw_body = &raw[header_end..];
    let (body_bytes, is_complete, body_consumed) = decode_http1_body_with_consumed(
        raw_body,
        &transfer_encoding,
        content_length,
        true,
    );
    let (body, _) = decompress_body(&body_bytes, &content_encoding);
    let body_size = body.len();

    let protocol = if content_type.to_ascii_lowercase().contains("grpc") {
        "gRPC".to_string()
    } else if headers
        .get("upgrade")
        .map(|u| u.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
    {
        "WebSocket".to_string()
    } else {
        ver.to_string()
    };

    let total_consumed = if is_complete {
        header_end + body_consumed
    } else {
        0
    };

    Some((
        ParseResult {
            protocol,
            method,
            url,
            host,
            status_code: 0,
            status_text: String::new(),
            headers,
            body,
            body_size,
            is_complete,
            is_request: true,
            content_encoding,
            content_type,
            error: String::new(),
            stream_id: 0,
            is_control_frame: false,
            body_from_chunks: false,
        },
        total_consumed,
    ))
}

/// Parses an HTTP/1.x request from raw bytes (handles chunked transfer & gzip/br/deflate/zstd).
pub fn parse_http1_request(raw: &[u8]) -> Option<ParseResult> {
    parse_http1_request_with_consumed(raw).map(|(r, _)| r)
}

/// Parses an HTTP/1.x response from raw bytes, returning `(ParseResult, consumed_bytes)`.
pub fn parse_http1_response_with_consumed(raw: &[u8]) -> Option<(ParseResult, usize)> {
    if !raw.starts_with(b"HTTP/") {
        return None;
    }
    let mut headers_buf = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let status = resp.parse(raw).ok()?;
    let header_end = match status {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return None,
    };

    let code = resp.code?;
    let reason = resp.reason.unwrap_or("").to_string();
    let ver = if resp.version.unwrap_or(1) == 0 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for h in resp.headers.iter() {
        let k = h.name.trim().to_ascii_lowercase();
        let v = String::from_utf8_lossy(h.value).trim().to_string();
        if let Some(existing) = headers.get_mut(&k) {
            existing.push_str(", ");
            existing.push_str(&v);
        } else {
            headers.insert(k, v);
        }
    }

    let content_type = headers.get("content-type").cloned().unwrap_or_default();
    let content_encoding = headers.get("content-encoding").cloned().unwrap_or_default();
    let transfer_encoding = headers
        .get("transfer-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let content_length = headers.get("content-length").and_then(|s| s.parse::<usize>().ok());

    let no_body_status = (100..200).contains(&code) || code == 204 || code == 304;
    let raw_body = &raw[header_end..];
    let (body_bytes, is_complete, body_consumed) = if no_body_status {
        (Bytes::new(), true, 0)
    } else {
        decode_http1_body_with_consumed(raw_body, &transfer_encoding, content_length, false)
    };
    let (body, _) = decompress_body(&body_bytes, &content_encoding);
    let body_size = body.len();

    let protocol = if content_type.to_ascii_lowercase().contains("grpc") {
        "gRPC".to_string()
    } else if code == 101
        && headers
            .get("upgrade")
            .map(|u| u.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
    {
        "WebSocket".to_string()
    } else {
        ver.to_string()
    };

    let total_consumed = if is_complete {
        header_end + body_consumed
    } else {
        0
    };

    Some((
        ParseResult {
            protocol,
            method: String::new(),
            url: String::new(),
            host: String::new(),
            status_code: code,
            status_text: reason,
            headers,
            body,
            body_size,
            is_complete,
            is_request: false,
            content_encoding,
            content_type,
            error: String::new(),
            stream_id: 0,
            is_control_frame: false,
            body_from_chunks: false,
        },
        total_consumed,
    ))
}

/// Parses an HTTP/1.x response from raw bytes.
pub fn parse_http1_response(raw: &[u8]) -> Option<ParseResult> {
    parse_http1_response_with_consumed(raw).map(|(r, _)| r)
}

pub fn decode_http1_body(
    raw_body: &[u8],
    transfer_encoding: &str,
    content_length: Option<usize>,
) -> (Bytes, bool) {
    let (b, c, _) = decode_http1_body_with_consumed(raw_body, transfer_encoding, content_length, false);
    (b, c)
}

pub fn decode_http1_body_with_consumed(
    raw_body: &[u8],
    transfer_encoding: &str,
    content_length: Option<usize>,
    is_request: bool,
) -> (Bytes, bool, usize) {
    if transfer_encoding.contains("chunked") {
        let mut out = Vec::new();
        let mut pos = 0;
        let mut complete = false;
        while pos < raw_body.len() {
            let Some(rel_end) = find_crlf(&raw_body[pos..]) else {
                break;
            };
            let line = std::str::from_utf8(&raw_body[pos..pos + rel_end]).unwrap_or("");
            let size_hex = line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
                break;
            };
            pos += rel_end + 2;
            if chunk_size == 0 {
                // Consume trailer headers (if any) up to terminating CRLF
                if raw_body.get(pos..pos + 2) == Some(b"\r\n") {
                    pos += 2;
                    complete = true;
                } else if let Some(trailer_end) = find_double_crlf(&raw_body[pos..]) {
                    pos += trailer_end + 4;
                    complete = true;
                }
                break;
            }
            let end = pos.saturating_add(chunk_size);
            if end + 2 > raw_body.len() {
                let take = end.min(raw_body.len());
                out.extend_from_slice(&raw_body[pos..take]);
                break;
            }
            out.extend_from_slice(&raw_body[pos..end]);
            pos = end;
            if raw_body.get(pos..pos + 2) == Some(b"\r\n") {
                pos += 2;
            }
        }
        return (Bytes::from(out), complete, if complete { pos } else { 0 });
    }

    if let Some(len) = content_length {
        let take = len.min(raw_body.len());
        let complete = raw_body.len() >= len;
        return (Bytes::copy_from_slice(&raw_body[..take]), complete, if complete { len } else { 0 });
    }

    // HTTP/1.x requests without Content-Length or Transfer-Encoding have no body (RFC 9112 §6.3)
    if is_request {
        return (Bytes::new(), true, 0);
    }

    (Bytes::copy_from_slice(raw_body), false, 0)
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn find_double_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn looks_like_http1_request(raw: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| raw.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http1_response(raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.is_complete);
        assert_eq!(&resp.body[..], b"hello world");
    }

    #[test]
    fn parses_request_url_and_host() {
        let raw = b"POST /v1/login HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let req = parse_http1_request(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.host, "api.example.com");
        assert_eq!(req.url, "https://api.example.com/v1/login");
        assert_eq!(&req.body[..], b"{\"ok\":true}");
    }
}
