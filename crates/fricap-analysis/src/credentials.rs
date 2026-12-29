use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};

use fricap_proto::{Finding, Flow, Severity};

use crate::redact::redact_secret;

struct SecretRule {
    needle: &'static str,
    title: &'static str,
    severity: Severity,
    pattern: Regex,
}

struct Scanner {
    ac: AhoCorasick,
    rules: Vec<SecretRule>,
    jwt_re: Regex,
    json_pw_re: Regex,
    json_tok_re: Regex,
}

fn scanner() -> &'static Scanner {
    static INSTANCE: OnceLock<Scanner> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let defs: &[(&str, &str, Severity, &str)] = &[
            ("AKIA", "AWS Access Key ID", Severity::High, r"AKIA[0-9A-Z]{16}"),
            ("ghp_", "GitHub Personal Access Token", Severity::High, r"ghp_[A-Za-z0-9]{30,}"),
            ("gho_", "GitHub OAuth Token", Severity::High, r"gho_[A-Za-z0-9]{30,}"),
            ("github_pat_", "GitHub Fine-Grained PAT", Severity::High, r"github_pat_[A-Za-z0-9_]{22,}"),
            ("glpat-", "GitLab Personal Access Token", Severity::High, r"glpat-[A-Za-z0-9\-_]{20,}"),
            ("xox", "Slack Token", Severity::High, r"xox[boaprs]-[A-Za-z0-9\-]{10,}"),
            ("hooks.slack.com/services/", "Slack Webhook URL", Severity::High, r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
            ("sk_live_", "Stripe Live Secret Key", Severity::Critical, r"sk_live_[A-Za-z0-9]{16,}"),
            ("pk_live_", "Stripe Live Publishable Key", Severity::Medium, r"pk_live_[A-Za-z0-9]{16,}"),
            ("AIza", "Google API Key", Severity::High, r"AIza[0-9A-Za-z\-_]{35}"),
            ("ya29.", "Google OAuth Access Token", Severity::High, r"ya29\.[0-9A-Za-z\-_]+"),
            ("SG.", "SendGrid API Key", Severity::High, r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
            ("npm_", "npm Access Token", Severity::High, r"npm_[A-Za-z0-9]{30,}"),
            ("dckr_pat_", "Docker Personal Access Token", Severity::High, r"dckr_pat_[A-Za-z0-9_\-]{20,}"),
            ("PRIVATE KEY-----", "Private Key Material (PEM)", Severity::Critical, r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
            ("PGP PRIVATE KEY", "PGP Private Key Block", Severity::Critical, r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        ];
        let needles: Vec<&str> = defs.iter().map(|d| d.0).collect();
        let rules = defs
            .iter()
            .map(|(n, t, s, r)| SecretRule {
                needle: n,
                title: t,
                severity: *s,
                pattern: Regex::new(r).unwrap(),
            })
            .collect();
        Scanner {
            ac: AhoCorasick::new(needles).unwrap(),
            rules,
            jwt_re: Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*").unwrap(),
            json_pw_re: Regex::new(r#"(?i)"(password|passwd|pwd|client_secret|aws_secret_access_key)"\s*:\s*"([^"]{3,})""#).unwrap(),
            json_tok_re: Regex::new(r#"(?i)"(access_token|refresh_token|id_token|api_key|apikey|auth_token|session_token|secret)"\s*:\s*"([^"]{6,})""#).unwrap(),
        }
    })
}

fn make_finding(
    flow: &Flow,
    severity: Severity,
    title: impl Into<String>,
    description: impl Into<String>,
    confidence: f64,
    location: &str,
    value_redacted: String,
    show_values: bool,
) -> Finding {
    let mut evidence = Map::new();
    evidence.insert("location".into(), json!(location));
    evidence.insert("value".into(), json!(value_redacted));
    evidence.insert("redacted".into(), json!(!show_values));
    evidence.insert("host".into(), json!(flow.display_host()));

    let mut metadata = Map::new();
    metadata.insert("category".into(), json!("secret"));

    Finding {
        severity,
        title: title.into(),
        description: description.into(),
        source: "credentials".to_string(),
        flow_id: flow.flow_id.clone(),
        confidence,
        timestamp: flow.started,
        evidence,
        metadata,
    }
}

pub fn scan_flow(flow: &Flow, show_values: bool) -> Vec<Finding> {
    let sc = scanner();
    let mut out = Vec::new();

    // 1. Inspect request headers & URL query parameters
    if let Some(ref req) = flow.request {
        for (k, v) in &req.headers {
            match k.as_str() {
                "authorization" => {
                    let lower = v.to_ascii_lowercase();
                    if let Some(tok) = lower.strip_prefix("bearer ") {
                        let orig = &v[v.len() - tok.len()..];
                        out.push(make_finding(
                            flow,
                            Severity::High,
                            "Bearer Token (Authorization Header)",
                            format!("检测到 Authorization Bearer 凭据 ({})", redact_secret(orig, show_values)),
                            0.95,
                            "request.header.authorization",
                            redact_secret(orig, show_values),
                            show_values,
                        ));
                    } else if lower.starts_with("basic ") {
                        let b64 = v[6..].trim();
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                            .unwrap_or_default();
                        let user = decoded.split(':').next().unwrap_or("");
                        out.push(make_finding(
                            flow,
                            Severity::Critical,
                            "Basic Auth 凭据暴露",
                            format!(
                                "Authorization Basic 凭据（用户：{user}，密码：{}）",
                                if show_values { decoded.as_str() } else { "<redacted>" }
                            ),
                            0.98,
                            "request.header.authorization",
                            redact_secret(b64, show_values),
                            show_values,
                        ));
                    }
                }
                "x-api-key" | "api-key" | "apikey" | "x-auth-token" | "x-access-token" => {
                    out.push(make_finding(
                        flow,
                        Severity::High,
                        format!("API Key Header ({k})"),
                        format!("请求头 {k} 携带认证令牌"),
                        0.9,
                        &format!("request.header.{k}"),
                        redact_secret(v, show_values),
                        show_values,
                    ));
                }
                "cookie" => {
                    let lower = v.to_ascii_lowercase();
                    if ["session", "token", "auth", "jwt", "sid"]
                        .iter()
                        .any(|w| lower.contains(w))
                    {
                        out.push(make_finding(
                            flow,
                            Severity::Medium,
                            "敏感认证 Cookie",
                            "Cookie 含 session/token/auth/jwt 等敏感字段".to_string(),
                            0.7,
                            "request.header.cookie",
                            redact_secret(v, show_values),
                            show_values,
                        ));
                    }
                }
                _ => {}
            }
        }

        // Sensitive URL query keys
        if let Some((_, query)) = req.url.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let kl = k.to_ascii_lowercase();
                    if [
                        "token", "access_token", "api_key", "apikey", "secret", "password",
                        "refresh_token", "client_secret", "session_id", "auth",
                    ]
                    .contains(&kl.as_str())
                        && !v.is_empty()
                    {
                        out.push(make_finding(
                            flow,
                            Severity::High,
                            format!("URL 参数包含敏感凭据 ({k})"),
                            format!("查询参数 {k} 在 URL 中明文传输"),
                            0.88,
                            "request.query",
                            redact_secret(v, show_values),
                            show_values,
                        ));
                    }
                }
            }
        }
    }

    // 2. Scan request & response bodies with SIMD Aho-Corasick + targeted regexes
    //    (skipping binary media/archives and bounding scan size to 256 KiB).
    let mut surfaces: Vec<(&str, String)> = Vec::new();
    if let Some(ref req) = flow.request {
        if let Some(txt) = crate::extract_scannable_body(&req.body, &req.content_type) {
            surfaces.push(("request.body", txt));
        }
        if let Some(auth) = req.headers.get("authorization") {
            surfaces.push(("request.header.authorization", auth.clone()));
        }
    }
    if let Some(ref resp) = flow.response {
        if let Some(txt) = crate::extract_scannable_body(&resp.body, &resp.content_type) {
            surfaces.push(("response.body", txt));
        }
    }

    for (loc, text) in surfaces {
        // SIMD multi-pattern prefilter
        let mut hit_rules = [false; 16];
        for m in sc.ac.find_iter(&text) {
            let idx = m.pattern().as_usize();
            if idx < hit_rules.len() {
                hit_rules[idx] = true;
            }
        }
        for (idx, hit) in hit_rules.iter().enumerate() {
            if *hit {
                let rule = &sc.rules[idx];
                if let Some(mat) = rule.pattern.find(&text) {
                    let s = mat.as_str();
                    out.push(make_finding(
                        flow,
                        rule.severity,
                        rule.title,
                        format!("命中特征 `{}`（位置：{loc}）", rule.needle),
                        0.92,
                        loc,
                        redact_secret(s, show_values),
                        show_values,
                    ));
                }
            }
        }

        // JWT detection + alg:none critical flag
        if let Some(m) = sc.jwt_re.find(&text) {
            let jwt = m.as_str();
            let header_part = jwt.split('.').next().unwrap_or("");
            let is_alg_none = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header_part)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|v| v.get("alg").and_then(Value::as_str).map(|s| s.eq_ignore_ascii_case("none")))
                .unwrap_or(false);
            let sev = if is_alg_none {
                Severity::Critical
            } else {
                Severity::High
            };
            let title = if is_alg_none {
                "JWT 使用危险算法 alg:none"
            } else {
                "检测到 JWT 令牌"
            };
            out.push(make_finding(
                flow,
                sev,
                title,
                format!("在 {loc} 中发现 JWT"),
                0.9,
                loc,
                redact_secret(jwt, show_values),
                show_values,
            ));
        }

        // JSON password & token fields
        if text.contains('"') {
            for cap in sc.json_pw_re.captures_iter(&text).take(4) {
                let key = &cap[1];
                let val = &cap[2];
                out.push(make_finding(
                    flow,
                    Severity::Critical,
                    format!("JSON 明文密码字段 ({key})"),
                    format!("在 {loc} 发现敏感字段 {key}"),
                    0.95,
                    loc,
                    redact_secret(val, show_values),
                    show_values,
                ));
            }
            for cap in sc.json_tok_re.captures_iter(&text).take(4) {
                let key = &cap[1];
                let val = &cap[2];
                out.push(make_finding(
                    flow,
                    Severity::High,
                    format!("JSON 敏感令牌字段 ({key})"),
                    format!("在 {loc} 发现认证字段 {key}"),
                    0.85,
                    loc,
                    redact_secret(val, show_values),
                    show_values,
                ));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use fricap_proto::ParseResult;

    #[test]
    fn detects_aws_key_and_jwt() {
        let flow = Flow {
            flow_id: "f1".into(),
            request: Some(ParseResult {
                method: "POST".into(),
                host: "api.example.com".into(),
                url: "https://api.example.com/auth?token=supersecret123".into(),
                headers: [("authorization".into(), "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.".into())].into(),
                body: Bytes::from_static(br#"{"aws":"AKIAIOSFODNN7EXAMPLE","password":"myStrongPassword!"}"#),
                ..Default::default()
            }),
            ..Default::default()
        };
        let findings = scan_flow(&flow, false);
        assert!(findings.iter().any(|f| f.title.contains("AWS")));
        assert!(findings.iter().any(|f| f.title.contains("alg:none")));
        assert!(findings.iter().any(|f| f.title.contains("密码")));
    }
}
