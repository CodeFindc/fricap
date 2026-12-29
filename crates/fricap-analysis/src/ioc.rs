use std::net::IpAddr;

use serde_json::{json, Map};
use sha2::{Digest, Sha256};

use fricap_proto::{Finding, Flow, Severity};

use crate::redact::redact_url_values;

fn is_private_ip(addr: &str) -> bool {
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local(),
    }
}

fn ioc_finding(flow: &Flow, severity: Severity, title: &str, value: String, kind: &str) -> Finding {
    let mut evidence = Map::new();
    evidence.insert("type".into(), json!(kind));
    evidence.insert("value".into(), json!(value));
    let mut metadata = Map::new();
    metadata.insert("category".into(), json!("network"));
    Finding {
        severity,
        title: title.to_string(),
        description: value,
        source: "ioc".to_string(),
        flow_id: flow.flow_id.clone(),
        confidence: 1.0,
        timestamp: flow.started,
        evidence,
        metadata,
    }
}

pub fn scan_flow(flow: &Flow, include_private_ips: bool, show_values: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if !flow.dst_addr.is_empty() && (include_private_ips || !is_private_ip(&flow.dst_addr)) {
        out.push(ioc_finding(
            flow,
            Severity::Info,
            "目标 IP 端点",
            format!("{}:{}", flow.dst_addr, flow.dst_port),
            "dst_ip",
        ));
    }

    if let Some(ref req) = flow.request {
        let host = flow.display_host();
        if !host.is_empty() && host != "unknown" {
            out.push(ioc_finding(flow, Severity::Info, "请求域名", host, "domain"));
        }
        if !req.url.is_empty() {
            out.push(ioc_finding(
                flow,
                Severity::Info,
                "请求 URL",
                format!("{} {}", req.method, redact_url_values(&req.url, show_values)),
                "url",
            ));
        }
        if let Some(ua) = req.headers.get("user-agent") {
            out.push(ioc_finding(flow, Severity::Info, "User-Agent", ua.clone(), "user_agent"));
        }
    }

    if let Some(ref resp) = flow.response {
        if let Some(server) = resp.headers.get("server") {
            out.push(ioc_finding(flow, Severity::Info, "Server 指纹", server.clone(), "server"));
        }
        if resp.body.len() >= 32 {
            let hash = hex::encode(Sha256::digest(&resp.body));
            out.push(ioc_finding(
                flow,
                Severity::Info,
                "响应体 SHA-256",
                hash,
                "response_sha256",
            ));
        }
    }
    out
}
