use base64::Engine;
use md5::Md5;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use fricap_proto::Flow;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryQuery {
    pub value: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub label: String,
}

fn default_kind() -> String {
    "free".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryHit {
    pub label: String,
    pub kind: String,
    pub transform: String,
    pub flow_id: String,
    pub flow_ref: String,
    pub host: String,
    pub direction: String,
    pub location: String,
    pub snippet: String,
}

/// Generates 7 encodings/hashes per canary value and traces leaks across all flows.
pub fn find_canary_values(flows: &[Flow], queries: &[CanaryQuery]) -> Vec<CanaryHit> {
    let mut expanded: Vec<(&CanaryQuery, Vec<(&'static str, String)>)> = Vec::new();
    for q in queries {
        if q.value.trim().is_empty() {
            continue;
        }
        let raw = q.value.as_bytes();
        let mut transforms = vec![
            ("plain", q.value.clone()),
            (
                "url_encoded",
                utf8_percent_encode(&q.value, NON_ALPHANUMERIC).to_string(),
            ),
            (
                "base64",
                base64::engine::general_purpose::STANDARD.encode(raw),
            ),
            ("hex", hex::encode(raw)),
            ("md5", hex::encode(Md5::digest(raw))),
            ("sha1", hex::encode(Sha1::digest(raw))),
            ("sha256", hex::encode(Sha256::digest(raw))),
        ];
        // Deduplicate identical transforms (e.g. plain ASCII digits == url_encoded)
        let mut seen = std::collections::HashSet::new();
        transforms.retain(|(_, v)| v.len() >= 3 && seen.insert(v.to_ascii_lowercase()));
        expanded.push((q, transforms));
    }

    let mut hits = Vec::new();
    for (idx, flow) in flows.iter().enumerate() {
        let fref = format!("f{}", idx + 1);
        let host = flow.display_host();

        let mut surfaces: Vec<(&str, &str, String)> = Vec::new();
        if let Some(ref req) = flow.request {
            surfaces.push(("write", "request.url", req.url.clone()));
            for (k, v) in &req.headers {
                surfaces.push(("write", "request.header", format!("{k}: {v}")));
            }
            if !req.body.is_empty() {
                surfaces.push(("write", "request.body", String::from_utf8_lossy(&req.body).into_owned()));
            }
        }
        if let Some(ref resp) = flow.response {
            for (k, v) in &resp.headers {
                surfaces.push(("read", "response.header", format!("{k}: {v}")));
            }
            if !resp.body.is_empty() {
                surfaces.push(("read", "response.body", String::from_utf8_lossy(&resp.body).into_owned()));
            }
        }

        for (dir, loc, text) in surfaces {
            let lower = text.to_ascii_lowercase();
            for (q, transforms) in &expanded {
                for (tname, needle) in transforms {
                    let nl = needle.to_ascii_lowercase();
                    if let Some(pos) = lower.find(&nl) {
                        let start = pos.saturating_sub(24);
                        let end = (pos + nl.len() + 24).min(text.len());
                        // Safe char boundary slice
                        let snippet: String = text
                            .get(start..end)
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| text.chars().take(80).collect());
                        hits.push(CanaryHit {
                            label: if q.label.is_empty() {
                                q.kind.clone()
                            } else {
                                q.label.clone()
                            },
                            kind: q.kind.clone(),
                            transform: (*tname).to_string(),
                            flow_id: flow.flow_id.clone(),
                            flow_ref: fref.clone(),
                            host: host.clone(),
                            direction: dir.to_string(),
                            location: loc.to_string(),
                            snippet,
                        });
                    }
                }
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use fricap_proto::ParseResult;

    #[test]
    fn traces_base64_and_sha256_canary_leaks() {
        let email = "alice@example.com";
        let b64 = base64::engine::general_purpose::STANDARD.encode(email);
        let sha = hex::encode(Sha256::digest(email.as_bytes()));
        let flow = Flow {
            flow_id: "c1".into(),
            request: Some(ParseResult {
                host: "tracker.example".into(),
                url: format!("https://tracker.example/log?u={b64}"),
                body: Bytes::from(format!(r#"{{"h":"{sha}"}}"#)),
                ..Default::default()
            }),
            ..Default::default()
        };
        let hits = find_canary_values(
            &[flow],
            &[CanaryQuery {
                value: email.into(),
                kind: "email".into(),
                label: "user-email".into(),
            }],
        );
        assert!(hits.iter().any(|h| h.transform == "base64"));
        assert!(hits.iter().any(|h| h.transform == "sha256"));
    }
}
