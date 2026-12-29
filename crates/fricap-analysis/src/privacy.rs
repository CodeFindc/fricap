use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map};

use fricap_proto::{Finding, Flow, Severity};

use crate::redact::{redact_email, redact_pan, redact_secret};

struct PrivacyRules {
    email: Regex,
    phone_cn: Regex,
    phone_e164: Regex,
    imei: Regex,
    mac: Regex,
    gaid_key: Regex,
    android_id_key: Regex,
    geo_pair: Regex,
    card_candidate: Regex,
}

fn rules() -> &'static PrivacyRules {
    static R: OnceLock<PrivacyRules> = OnceLock::new();
    R.get_or_init(|| PrivacyRules {
        email: Regex::new(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,12}").unwrap(),
        phone_cn: Regex::new(r"(?i)(?:phone|mobile|tel|msisdn)[^0-9]{0,12}(1[3-9]\d{9})\b").unwrap(),
        phone_e164: Regex::new(r"\+[1-9]\d{7,14}\b").unwrap(),
        imei: Regex::new(r"(?i)imei[^0-9]{0,10}(\d{15})\b").unwrap(),
        mac: Regex::new(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b").unwrap(),
        gaid_key: Regex::new(r#"(?i)(gaid|idfa|aaid|idfv|adid|advertising_id)["']?\s*[:=]\s*["']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12})"#).unwrap(),
        android_id_key: Regex::new(r#"(?i)(android_id|androidid)["']?\s*[:=]\s*["']?([0-9a-fA-F]{16})\b"#).unwrap(),
        geo_pair: Regex::new(r#"(?i)"(lat|latitude)"\s*:\s*(-?\d{1,2}\.\d{3,})[^}]{0,80}"(lon|lng|longitude)"\s*:\s*(-?\d{1,3}\.\d{3,})"#).unwrap(),
        card_candidate: Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap(),
    })
}

pub fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else {
            return false;
        };
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    digits.len() >= 12 && sum % 10 == 0
}

fn pii_finding(
    flow: &Flow,
    severity: Severity,
    title: &str,
    desc: String,
    compliance: &[&str],
    location: &str,
    value: String,
    show_values: bool,
) -> Finding {
    let mut evidence = Map::new();
    evidence.insert("location".into(), json!(location));
    evidence.insert("value".into(), json!(value));
    evidence.insert("redacted".into(), json!(!show_values));
    evidence.insert("host".into(), json!(flow.display_host()));

    let mut metadata = Map::new();
    metadata.insert("category".into(), json!("pii"));
    metadata.insert("compliance".into(), json!(compliance));

    Finding {
        severity,
        title: title.to_string(),
        description: desc,
        source: "privacy".to_string(),
        flow_id: flow.flow_id.clone(),
        confidence: 0.85,
        timestamp: flow.started,
        evidence,
        metadata,
    }
}

pub fn scan_flow(flow: &Flow, show_values: bool) -> Vec<Finding> {
    let r = rules();
    let mut out = Vec::new();
    let mut surfaces = Vec::new();

    if let Some(ref req) = flow.request {
        if !req.url.is_empty() {
            surfaces.push(("request.url", req.url.clone()));
        }
        if let Some(txt) = crate::extract_scannable_body(&req.body, &req.content_type) {
            surfaces.push(("request.body", txt));
        }
    }
    if let Some(ref resp) = flow.response {
        if let Some(txt) = crate::extract_scannable_body(&resp.body, &resp.content_type) {
            surfaces.push(("response.body", txt));
        }
    }

    for (loc, text) in surfaces {
        if let Some(m) = r.email.find(&text) {
            let masked = redact_email(m.as_str(), show_values);
            out.push(pii_finding(
                flow,
                Severity::Low,
                "检测到邮箱地址 (Email)",
                format!("在 {loc} 中发现邮箱：{masked}"),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                masked,
                show_values,
            ));
        }
        if let Some(cap) = r.phone_cn.captures(&text) {
            let masked = redact_secret(&cap[1], show_values);
            out.push(pii_finding(
                flow,
                Severity::Medium,
                "检测到手机号上报",
                format!("在 {loc} 中发现疑似中国大陆手机号：{masked}"),
                &["PIPL", "GDPR"],
                loc,
                masked,
                show_values,
            ));
        } else if let Some(m) = r.phone_e164.find(&text) {
            let masked = redact_secret(m.as_str(), show_values);
            out.push(pii_finding(
                flow,
                Severity::Low,
                "检测到国际电话号码 (E.164)",
                format!("在 {loc} 中发现：{masked}"),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                masked,
                show_values,
            ));
        }
        if let Some(cap) = r.imei.captures(&text) {
            let candidate = &cap[1];
            if luhn_valid(candidate) {
                let masked = redact_secret(candidate, show_values);
                out.push(pii_finding(
                    flow,
                    Severity::Medium,
                    "检测到设备 IMEI (Luhn 校验通过)",
                    format!("在 {loc} 中检测到 IMEI：{masked}"),
                    &["PIPL", "GDPR", "CCPA"],
                    loc,
                    masked,
                    show_values,
                ));
            }
        }
        if let Some(cap) = r.gaid_key.captures(&text) {
            let masked = redact_secret(&cap[2], show_values);
            out.push(pii_finding(
                flow,
                Severity::Medium,
                &format!("检测到广告标识符 ({})", &cap[1]),
                format!("在 {loc} 中上报设备广告 ID"),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                masked,
                show_values,
            ));
        }
        if let Some(cap) = r.android_id_key.captures(&text) {
            let masked = redact_secret(&cap[2], show_values);
            out.push(pii_finding(
                flow,
                Severity::Medium,
                "检测到 Android ID 上报",
                format!("在 {loc} 中发现字段 {}", &cap[1]),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                masked,
                show_values,
            ));
        }
        if let Some(m) = r.mac.find(&text) {
            let masked = redact_secret(m.as_str(), show_values);
            out.push(pii_finding(
                flow,
                Severity::Low,
                "检测到 MAC 地址",
                format!("在 {loc} 中发现硬件 MAC 地址"),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                masked,
                show_values,
            ));
        }
        if let Some(cap) = r.geo_pair.captures(&text) {
            let val = if show_values {
                format!("{},{}", &cap[2], &cap[4])
            } else {
                "<lat>,<lon>".to_string()
            };
            out.push(pii_finding(
                flow,
                Severity::Medium,
                "检测到精确经纬度位置上报",
                format!("在 {loc} 中发现地理位置坐标对"),
                &["PIPL", "GDPR", "CCPA"],
                loc,
                val,
                show_values,
            ));
        }
        for m in r.card_candidate.find_iter(&text).take(3) {
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                let masked = redact_pan(&digits, show_values);
                out.push(pii_finding(
                    flow,
                    Severity::High,
                    "检测到疑似银行卡号 (PAN / Luhn)",
                    format!("在 {loc} 中发现符合 Luhn 校验的卡号：{masked}"),
                    &["PCI-DSS", "PIPL", "GDPR"],
                    loc,
                    masked,
                    show_values,
                ));
                break;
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
    fn detects_imei_geo_and_email_redacted() {
        // 490154203237518 is a standard Luhn-valid test IMEI
        let flow = Flow {
            flow_id: "p1".into(),
            request: Some(ParseResult {
                body: Bytes::from_static(
                    br#"{"email":"alice@example.com","imei":"490154203237518","lat":39.9042,"lon":116.4074}"#,
                ),
                ..Default::default()
            }),
            ..Default::default()
        };
        let findings = scan_flow(&flow, false);
        assert!(findings.iter().any(|f| f.title.contains("邮箱")));
        assert!(findings.iter().any(|f| f.title.contains("IMEI")));
        assert!(findings.iter().any(|f| f.title.contains("经纬度")));
        assert!(findings.iter().all(|f| !f.description.contains("alice@example.com")));
    }
}
