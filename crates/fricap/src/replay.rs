use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::api::build_body_view;

const MAX_REPLAY_REQ_BODY: usize = 4 * 1024 * 1024;
const MAX_REPLAY_RESP_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    /// "text" (default) or "base64"
    #[serde(default)]
    pub body_encoding: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default = "default_true")]
    pub follow_redirects: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u32,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub http2: bool,
}

fn default_true() -> bool {
    true
}

fn default_timeout_secs() -> u32 {
    15
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayResponse {
    pub status_code: u16,
    pub status_text: String,
    pub http_version: String,
    pub duration_ms: f64,
    pub size_bytes: usize,
    pub effective_url: String,
    pub remote_addr: String,
    pub headers: BTreeMap<String, String>,
    pub raw_header_blocks: Vec<String>,
    pub body: Value,
    pub body_base64: Option<String>,
    pub curl: String,
}

fn resolve_curl_binary() -> &'static str {
    if cfg!(target_os = "android") && Path::new("/system/bin/curl").exists() {
        "/system/bin/curl"
    } else {
        "curl"
    }
}

fn validate_method(m: &str) -> Result<String> {
    let up = m.trim().to_ascii_uppercase();
    if up.is_empty()
        || up.len() > 16
        || !up
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(anyhow!("无效的 HTTP Method: {m}"));
    }
    Ok(up)
}

fn validate_url(u: &str) -> Result<String> {
    let trimmed = u.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(anyhow!("重放 URL 必须以 http:// 或 https:// 开头"));
    }
    if trimmed.len() > 16 * 1024 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(anyhow!("重放 URL 包含非法控制字符或超出长度限制"));
    }
    Ok(trimmed.to_string())
}

fn validate_proxy(p: &str) -> Result<String> {
    let trimmed = p.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with('-')
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(anyhow!("无效的代理地址格式"));
    }
    Ok(trimmed.to_string())
}

fn is_header_skipped(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with(':')
        || lower == "content-length"
        || lower == "transfer-encoding"
        || lower == "accept-encoding"
        || lower == "connection"
        || lower == "keep-alive"
}

fn sanitize_header(k: &str, v: &str) -> Option<(String, String)> {
    let key = k.trim();
    if is_header_skipped(key) {
        return None;
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    Some((key.to_string(), v.trim().to_string()))
}

pub fn build_replay_curl(req: &ReplayRequest) -> String {
    let method = req.method.trim().to_ascii_uppercase();
    let mut parts = if method == "HEAD" {
        vec![format!(
            "curl -I '{}'",
            req.url.trim().replace('\'', "'\\''")
        )]
    } else {
        vec![format!(
            "curl -X {} '{}'",
            if method.is_empty() { "GET" } else { &method },
            req.url.trim().replace('\'', "'\\''")
        )]
    };
    if req.insecure_tls {
        parts.push("-k".to_string());
    }
    if req.follow_redirects {
        parts.push("-L".to_string());
    }
    if let Some(ref p) = req.proxy {
        if !p.trim().is_empty() {
            parts.push(format!("-x '{}'", p.trim().replace('\'', "'\\''")));
        }
    }
    for (k, v) in &req.headers {
        if let Some((sk, sv)) = sanitize_header(k, v) {
            parts.push(format!("-H '{}: {}'", sk, sv.replace('\'', "'\\''")));
        }
    }
    if !req.body.is_empty() && req.body.len() <= 16384 {
        if req.body_encoding.as_deref() == Some("base64") {
            parts.push("--data-binary @body.bin".to_string());
        } else {
            parts.push(format!("--data-raw '{}'", req.body.replace('\'', "'\\''")));
        }
    }
    parts.join(" \\\n  ")
}

pub async fn execute_replay(req: ReplayRequest) -> Result<ReplayResponse> {
    let method = validate_method(&req.method)?;
    let url = validate_url(&req.url)?;
    let timeout = req.timeout_secs.clamp(1, 60);
    let proxy = match req.proxy.as_deref() {
        Some(p) => validate_proxy(p)?,
        None => String::new(),
    };

    let body_bytes: Vec<u8> = if req.body.is_empty() {
        Vec::new()
    } else if req.body_encoding.as_deref() == Some("base64") {
        base64::engine::general_purpose::STANDARD
            .decode(req.body.trim())
            .context("请求体 Base64 解码失败")?
    } else {
        req.body.as_bytes().to_vec()
    };
    if body_bytes.len() > MAX_REPLAY_REQ_BODY {
        return Err(anyhow!("重放请求体超过 4 MiB 上限"));
    }

    let tmp = tempfile::tempdir().context("无法创建重放临时目录")?;
    let resp_headers_path = tmp.path().join("resp_headers.txt");
    let resp_body_path = tmp.path().join("resp_body.bin");
    let req_body_path = tmp.path().join("req_body.bin");

    let curl_bin = resolve_curl_binary();
    let mut cmd = Command::new(curl_bin);
    cmd.arg("-sS")
        .arg("--compressed")
        .arg("--max-time")
        .arg(timeout.to_string())
        .arg("--connect-timeout")
        .arg(timeout.min(10).to_string())
        .arg("-D")
        .arg(&resp_headers_path)
        .arg("-o")
        .arg(&resp_body_path)
        .arg("-w")
        .arg("%{http_code}\t%{time_total}\t%{size_download}\t%{url_effective}\t%{remote_ip}\t%{remote_port}\t%{http_version}");

    if method == "HEAD" {
        // Never use `-X HEAD` with curl: it waits for `Content-Length` body bytes until timeout.
        cmd.arg("--head");
    } else {
        cmd.arg("-X").arg(&method);
    }

    if cfg!(target_os = "android") && Path::new("/apex/com.android.conscrypt/cacerts").is_dir() {
        cmd.arg("--capath").arg("/apex/com.android.conscrypt/cacerts");
    }
    if req.insecure_tls {
        cmd.arg("-k");
    }
    if req.follow_redirects {
        cmd.arg("-L").arg("--max-redirs").arg("8");
    }
    if req.http2 {
        cmd.arg("--http2");
    }
    if !proxy.is_empty() {
        cmd.arg("-x").arg(&proxy);
    }

    for (k, v) in &req.headers {
        if let Some((sk, sv)) = sanitize_header(k, v) {
            cmd.arg("-H").arg(format!("{sk}: {sv}"));
        }
    }

    if !body_bytes.is_empty() {
        fs::write(&req_body_path, &body_bytes)?;
        cmd.arg("--data-binary")
            .arg(format!("@{}", req_body_path.display()));
    }

    cmd.arg("--").arg(&url);

    let output = tokio::time::timeout(Duration::from_secs(u64::from(timeout) + 5), cmd.output())
        .await
        .map_err(|_| anyhow!("重放请求超时（>{timeout}s）"))?
        .with_context(|| format!("调用 {curl_bin} 失败"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!(
            "重放请求失败（curl 退出码 {:?}）：{}",
            output.status.code(),
            if stderr.is_empty() {
                "网络连接或 TLS 握手失败（可尝试开启忽略证书 -k）"
            } else {
                &stderr
            }
        ));
    }

    let meta_str = String::from_utf8_lossy(&output.stdout);
    let cols: Vec<&str> = meta_str.trim().split('\t').collect();
    let status_code = cols
        .first()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let duration_ms = cols
        .get(1)
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
        * 1000.0;
    let effective_url = cols
        .get(3)
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| url.clone());
    let remote_ip = cols.get(4).copied().unwrap_or("");
    let remote_port = cols.get(5).copied().unwrap_or("");
    let remote_addr = if !remote_ip.is_empty() {
        format!("{remote_ip}:{remote_port}")
    } else {
        String::new()
    };
    let http_version = match cols.get(6).copied().unwrap_or("") {
        "1.0" => "HTTP/1.0".to_string(),
        "1.1" => "HTTP/1.1".to_string(),
        "2" | "2.0" => "HTTP/2".to_string(),
        "3" | "3.0" => "HTTP/3".to_string(),
        other if !other.is_empty() => format!("HTTP/{other}"),
        _ => "HTTP".to_string(),
    };

    let raw_headers_text = fs::read_to_string(&resp_headers_path).unwrap_or_default();
    let (status_text, headers, raw_header_blocks) = parse_response_headers(&raw_headers_text);

    let mut resp_bytes = if method == "HEAD" {
        Vec::new()
    } else {
        fs::read(&resp_body_path).unwrap_or_default()
    };
    let size_bytes = resp_bytes.len();
    if resp_bytes.len() > MAX_REPLAY_RESP_BODY {
        resp_bytes.truncate(MAX_REPLAY_RESP_BODY);
    }

    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");

    let body = build_body_view(&resp_bytes, content_type);
    let body_base64 = if !resp_bytes.is_empty() && resp_bytes.len() <= 512 * 1024 {
        Some(base64::engine::general_purpose::STANDARD.encode(&resp_bytes))
    } else {
        None
    };

    Ok(ReplayResponse {
        status_code,
        status_text,
        http_version,
        duration_ms,
        size_bytes,
        effective_url,
        remote_addr,
        headers,
        raw_header_blocks,
        body,
        body_base64,
        curl: build_replay_curl(&req),
    })
}

fn parse_response_headers(raw: &str) -> (String, BTreeMap<String, String>, Vec<String>) {
    let normalized = raw.replace("\r\n", "\n");
    let blocks: Vec<String> = normalized
        .split("\n\n")
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .collect();

    let mut status_text = String::new();
    let mut headers = BTreeMap::new();
    if let Some(last) = blocks.last() {
        let mut lines = last.lines();
        if let Some(status_line) = lines.next() {
            // e.g. "HTTP/2 200 OK" or "HTTP/1.1 200 OK"
            let mut parts = status_line.splitn(3, ' ');
            let _ver = parts.next();
            let _code = parts.next();
            status_text = parts.next().unwrap_or("").trim().to_string();
        }
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str("\n");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }
        }
    }
    (status_text, headers, blocks)
}
