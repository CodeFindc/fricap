use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use fricap_proto::Flow;

/// Exports captured flows to HAR v1.2 JSON format.
pub fn export_har(flows: &[Flow], include_bodies: bool) -> Result<String> {
    let mut entries = Vec::new();
    for flow in flows {
        let Some(ref req) = flow.request else {
            continue;
        };
        let started_dt = DateTime::<Utc>::from_timestamp(
            flow.started as i64,
            ((flow.started.fract()) * 1_000_000_000.0) as u32,
        )
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
        let time_ms = ((flow.ended - flow.started).max(0.0)) * 1000.0;

        let req_headers: Vec<Value> = req
            .headers
            .iter()
            .filter(|(k, _)| !k.starts_with(':'))
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect();

        let mut req_obj = json!({
            "method": req.method,
            "url": req.url,
            "httpVersion": req.protocol,
            "cookies": [],
            "headers": req_headers,
            "queryString": [],
            "headersSize": -1,
            "bodySize": req.body_size,
        });
        if include_bodies && !req.body.is_empty() {
            match std::str::from_utf8(&req.body) {
                Ok(text) => {
                    req_obj["postData"] = json!({
                        "mimeType": req.content_type,
                        "text": text,
                    });
                }
                Err(_) => {
                    use base64::Engine;
                    req_obj["postData"] = json!({
                        "mimeType": req.content_type,
                        "text": base64::engine::general_purpose::STANDARD.encode(&req.body),
                        "encoding": "base64",
                    });
                }
            }
        }

        let resp_obj = if let Some(ref resp) = flow.response {
            let resp_headers: Vec<Value> = resp
                .headers
                .iter()
                .filter(|(k, _)| !k.starts_with(':'))
                .map(|(k, v)| json!({"name": k, "value": v}))
                .collect();
            let mut content = json!({
                "size": resp.body_size,
                "mimeType": resp.content_type,
            });
            if include_bodies && !resp.body.is_empty() {
                match std::str::from_utf8(&resp.body) {
                    Ok(text) => {
                        content["text"] = json!(text);
                    }
                    Err(_) => {
                        use base64::Engine;
                        content["text"] =
                            json!(base64::engine::general_purpose::STANDARD.encode(&resp.body));
                        content["encoding"] = json!("base64");
                    }
                }
            }
            json!({
                "status": resp.status_code,
                "statusText": resp.status_text,
                "httpVersion": resp.protocol,
                "cookies": [],
                "headers": resp_headers,
                "content": content,
                "redirectURL": resp.headers.get("location").cloned().unwrap_or_default(),
                "headersSize": -1,
                "bodySize": resp.body_size,
            })
        } else {
            json!({
                "status": 0,
                "statusText": "",
                "httpVersion": req.protocol,
                "cookies": [],
                "headers": [],
                "content": {"size": 0, "mimeType": ""},
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": 0,
            })
        };

        entries.push(json!({
            "startedDateTime": started_dt,
            "time": time_ms,
            "request": req_obj,
            "response": resp_obj,
            "cache": {},
            "timings": {"send": 0, "wait": time_ms, "receive": 0},
        }));
    }

    let har = json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "friCap", "version": "0.1.0"},
            "entries": entries,
        }
    });
    Ok(serde_json::to_string_pretty(&har)?)
}
