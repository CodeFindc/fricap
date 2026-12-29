use url::Url;

pub fn redact_secret(val: &str, show_values: bool) -> String {
    if show_values {
        return val.to_string();
    }
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= 6 {
        return "••••••".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    format!("{prefix}…[redacted:{}]", chars.len())
}

pub fn redact_email(val: &str, show_values: bool) -> String {
    if show_values {
        return val.to_string();
    }
    if let Some((local, domain)) = val.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        format!("{first}***@{domain}")
    } else {
        "<email>".to_string()
    }
}

pub fn redact_pan(val: &str, show_values: bool) -> String {
    if show_values {
        return val.to_string();
    }
    let digits: String = val.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 12 {
        format!("{}******{}", &digits[..6], &digits[digits.len() - 4..])
    } else {
        "<pan>".to_string()
    }
}

pub fn redact_url_values(raw: &str, show_values: bool) -> String {
    if show_values {
        return raw.to_string();
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return raw.to_string();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("<redacted>"));
    }
    if parsed.query().is_some() {
        let keys: Vec<String> = parsed.query_pairs().map(|(k, _)| k.into_owned()).collect();
        let rebuilt = keys
            .into_iter()
            .map(|k| format!("{k}=<redacted>"))
            .collect::<Vec<_>>()
            .join("&");
        parsed.set_query(Some(&rebuilt));
    }
    if parsed.fragment().is_some() {
        parsed.set_fragment(Some("<redacted>"));
    }
    parsed.to_string()
}

pub fn value_shape(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return "str(empty)".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") {
        return "str(bearer-auth)".to_string();
    }
    if lower.starts_with("basic ") {
        return "str(basic-auth)".to_string();
    }
    if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 {
        return "str(jwt)".to_string();
    }
    if trimmed.contains('@') && trimmed.contains('.') && !trimmed.contains(' ') {
        return "str(email-like)".to_string();
    }
    if trimmed.parse::<i64>().is_ok() {
        return "int".to_string();
    }
    if trimmed.parse::<f64>().is_ok() {
        return "float".to_string();
    }
    if lower == "true" || lower == "false" {
        return "bool".to_string();
    }
    if trimmed.len() == 36 && trimmed.chars().filter(|&c| c == '-').count() == 4 {
        return "str(uuid)".to_string();
    }
    "str".to_string()
}

pub fn templatize_path(path: &str) -> String {
    let clean = path.split('?').next().unwrap_or(path);
    let parts: Vec<&str> = clean.split('/').collect();
    parts
        .into_iter()
        .map(|seg| {
            if seg.is_empty() {
                return seg;
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                return "{id}";
            }
            if seg.len() == 36 && seg.chars().filter(|&c| c == '-').count() == 4 {
                return "{uuid}";
            }
            if seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit()) {
                return "{hex}";
            }
            if seg.len() >= 28 && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return "{token}";
            }
            seg
        })
        .collect::<Vec<_>>()
        .join("/")
}
