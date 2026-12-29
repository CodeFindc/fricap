use crate::models::{FlowSummary, Severity};

/// Simple, fast Wireshark/friTap-style display filter evaluator supporting:
/// - `field == "val"`, `!=`, `contains`, `>=`, `<=`, `>`, `<`
/// - Boolean combinators `and`, `or`, `not`
/// - Bare substring search (matches host, url, protocol, method, sdk)
#[derive(Debug, Clone)]
pub enum FilterExpr {
    All,
    Text(String),
    Cmp {
        field: String,
        op: CmpOp,
        value: String,
    },
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Contains,
    Ge,
    Le,
    Gt,
    Lt,
}

pub fn parse_filter(input: &str) -> Result<FilterExpr, String> {
    let s = input.trim();
    if s.is_empty() {
        return Ok(FilterExpr::All);
    }

    // Split on top-level ` or `
    if let Some((l, r)) = split_top_level(s, " or ") {
        return Ok(FilterExpr::Or(
            Box::new(parse_filter(l)?),
            Box::new(parse_filter(r)?),
        ));
    }
    // Split on top-level ` and `
    if let Some((l, r)) = split_top_level(s, " and ") {
        return Ok(FilterExpr::And(
            Box::new(parse_filter(l)?),
            Box::new(parse_filter(r)?),
        ));
    }
    // Leading `not `
    if s.len() > 4 && s[..4].eq_ignore_ascii_case("not ") {
        return Ok(FilterExpr::Not(Box::new(parse_filter(&s[4..])?)));
    }
    // Surrounding parens
    if s.starts_with('(') && s.ends_with(')') && parens_wrap_all(s) {
        return parse_filter(&s[1..s.len() - 1]);
    }

    for (token, op) in [
        (" contains ", CmpOp::Contains),
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        (">=", CmpOp::Ge),
        ("<=", CmpOp::Le),
        (">", CmpOp::Gt),
        ("<", CmpOp::Lt),
    ] {
        if let Some(pos) = find_outside_quotes(s, token) {
            let field = s[..pos].trim().to_ascii_lowercase();
            let raw_val = s[pos + token.len()..].trim();
            let value = unquote(raw_val).to_string();
            if field.is_empty() {
                return Err(format!("missing field name before '{token}'"));
            }
            return Ok(FilterExpr::Cmp { field, op, value });
        }
    }

    Ok(FilterExpr::Text(unquote(s).to_ascii_lowercase()))
}

impl FilterExpr {
    pub fn matches_summary(&self, s: &FlowSummary) -> bool {
        match self {
            Self::All => true,
            Self::Text(q) => {
                s.host.to_ascii_lowercase().contains(q)
                    || s.url.to_ascii_lowercase().contains(q)
                    || s.protocol.to_ascii_lowercase().contains(q)
                    || s.method.to_ascii_lowercase().contains(q)
                    || s.sdk
                        .as_deref()
                        .map(|k| k.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    || s.dst_addr.contains(q)
            }
            Self::And(a, b) => a.matches_summary(s) && b.matches_summary(s),
            Self::Or(a, b) => a.matches_summary(s) || b.matches_summary(s),
            Self::Not(inner) => !inner.matches_summary(s),
            Self::Cmp { field, op, value } => eval_field(s, field, *op, value),
        }
    }
}

fn eval_field(s: &FlowSummary, field: &str, op: CmpOp, value: &str) -> bool {
    let val_lower = value.to_ascii_lowercase();
    match field {
        "http.host" | "host" => cmp_str(&s.host, op, &val_lower),
        "http.url" | "url" | "path" => cmp_str(&s.url, op, &val_lower),
        "http.method" | "method" | "http.request.method" => cmp_str(&s.method, op, &val_lower),
        "protocol" | "proto" => cmp_str(&s.protocol, op, &val_lower),
        "content_type" | "http.content_type" => cmp_str(&s.content_type, op, &val_lower),
        "sdk" => cmp_str(s.sdk.as_deref().unwrap_or(""), op, &val_lower),
        "phase" => cmp_str(s.phase.as_deref().unwrap_or(""), op, &val_lower),
        "dst" | "ip.dst" => cmp_str(&s.dst_addr, op, &val_lower),
        "src" | "ip.src" => cmp_str(&s.src_addr, op, &val_lower),
        "http.response.code" | "status" | "code" => {
            if let Ok(rhs) = value.parse::<u64>() {
                cmp_num(s.status_code as u64, op, rhs)
            } else {
                false
            }
        }
        "bytes" | "size" | "total_bytes" => {
            if let Ok(rhs) = value.parse::<u64>() {
                cmp_num(s.total_bytes as u64, op, rhs)
            } else {
                false
            }
        }
        "findings" | "finding.count" => {
            if let Ok(rhs) = value.parse::<u64>() {
                cmp_num(s.finding_count as u64, op, rhs)
            } else {
                false
            }
        }
        "severity" | "finding.severity" => {
            let Some(rhs) = Severity::parse_loose(value) else {
                return false;
            };
            let Some(lhs) = s.max_severity else {
                return false;
            };
            // Note: lower rank() = higher severity (critical=0, info=4).
            match op {
                CmpOp::Eq => lhs == rhs,
                CmpOp::Ne => lhs != rhs,
                CmpOp::Ge => lhs.rank() <= rhs.rank(),
                CmpOp::Le => lhs.rank() >= rhs.rank(),
                CmpOp::Gt => lhs.rank() < rhs.rank(),
                CmpOp::Lt => lhs.rank() > rhs.rank(),
                CmpOp::Contains => lhs == rhs,
            }
        }
        _ => false,
    }
}

fn cmp_str(lhs: &str, op: CmpOp, rhs_lower: &str) -> bool {
    let l = lhs.to_ascii_lowercase();
    match op {
        CmpOp::Eq => l == rhs_lower,
        CmpOp::Ne => l != rhs_lower,
        CmpOp::Contains => l.contains(rhs_lower),
        CmpOp::Gt => l.as_str() > rhs_lower,
        CmpOp::Lt => l.as_str() < rhs_lower,
        CmpOp::Ge => l.as_str() >= rhs_lower,
        CmpOp::Le => l.as_str() <= rhs_lower,
    }
}

fn cmp_num(lhs: u64, op: CmpOp, rhs: u64) -> bool {
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Ge => lhs >= rhs,
        CmpOp::Le => lhs <= rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Contains => false,
    }
}

fn unquote(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn split_top_level<'a>(s: &'a str, needle: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let needle_lower = needle.to_ascii_lowercase();
    let mut depth = 0i32;
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ if depth == 0 && i + needle.len() <= bytes.len() => {
                    if s[i..i + needle.len()].to_ascii_lowercase() == needle_lower {
                        return Some((&s[..i], &s[i + needle.len()..]));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_outside_quotes(s: &str, needle: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let needle_lower = needle.to_ascii_lowercase();
    let mut in_quote: Option<u8> = None;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if i + needle.len() <= bytes.len()
            && s[i..i + needle.len()].to_ascii_lowercase() == needle_lower
        {
            return Some(i);
        }
    }
    None
}

fn parens_wrap_all(s: &str) -> bool {
    let mut depth = 0i32;
    let mut in_quote: Option<u8> = None;
    for (i, b) in s.as_bytes().iter().enumerate() {
        if let Some(q) = in_quote {
            if *b == q {
                in_quote = None;
            }
        } else {
            match *b {
                b'"' | b'\'' => in_quote = Some(*b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 && i < s.len() - 1 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    depth == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FlowState;

    #[test]
    fn evaluates_compound_filter() {
        let f = parse_filter(r#"http.host contains "api" and http.response.code >= 400"#).unwrap();
        let s = FlowSummary {
            flow_id: "1".into(),
            flow_ref: Some("f1".into()),
            connection_id: "c1".into(),
            src_addr: "10.0.0.1".into(),
            src_port: 1234,
            dst_addr: "1.2.3.4".into(),
            dst_port: 443,
            ssl_session_id: "".into(),
            state: FlowState::Complete,
            started: 1.0,
            ended: 2.0,
            duration: 1.0,
            transport: "tls".into(),
            protocol: "HTTP/2".into(),
            method: "POST".into(),
            url: "https://api.example.com/v1".into(),
            host: "api.example.com".into(),
            status_code: 500,
            status_text: "".into(),
            content_type: "application/json".into(),
            body_size: 20,
            total_bytes: 100,
            detected_protocol: "HTTP/2".into(),
            process_name: "".into(),
            tls_sni: "".into(),
            tls_alpn: "".into(),
            sdk: None,
            sdk_category: None,
            transport_kind: None,
            tag_count: 0,
            finding_count: 1,
            max_severity: Some(Severity::High),
            has_notes: false,
            has_request: true,
            has_response: true,
            stream_id: None,
            phase: None,
        };
        assert!(f.matches_summary(&s));
    }
}
