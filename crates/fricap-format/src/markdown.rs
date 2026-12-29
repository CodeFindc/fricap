use fricap_proto::{Finding, Flow, Severity};

/// Renders a concise Markdown traffic & security audit report suitable for sharing.
pub fn export_markdown(target: &str, flows: &[Flow], findings: &[Finding]) -> String {
    let mut out = String::new();
    out.push_str(&format!("# friCap 流量分析报告：{target}\n\n"));
    let total_bytes: usize = flows.iter().map(Flow::total_bytes).sum();
    out.push_str(&format!(
        "- **总 Flow 数**：{}\n- **总解密字节数**：{} bytes\n- **风险/指标发现数**：{}\n\n",
        flows.len(),
        total_bytes,
        findings.len()
    ));

    // Severity counts
    let mut counts = [0usize; 5];
    for f in findings {
        counts[f.severity.rank() as usize] += 1;
    }
    out.push_str("## 告警汇总\n\n");
    out.push_str("| 严重度 | 数量 |\n|---|---:|\n");
    for (sev, cnt) in [
        (Severity::Critical, counts[0]),
        (Severity::High, counts[1]),
        (Severity::Medium, counts[2]),
        (Severity::Low, counts[3]),
        (Severity::Info, counts[4]),
    ] {
        out.push_str(&format!("| `{}` | {} |\n", sev.as_str().to_uppercase(), cnt));
    }
    out.push('\n');

    out.push_str("## 关键发现（前 100 条）\n\n");
    for f in findings.iter().take(100) {
        out.push_str(&format!(
            "- **[{}]** (`{}` / `{}`) {} — {}\n",
            f.severity.as_str().to_uppercase(),
            f.source,
            f.category(),
            f.title.replace('\n', " "),
            f.description.replace('\n', " ")
        ));
    }
    out.push('\n');

    out.push_str("## 流量概览（前 100 条）\n\n");
    out.push_str("| 协议 | 方法 | 状态 | Host | 字节 |\n|---|---|---:|---|---:|\n");
    for flow in flows.iter().take(100) {
        let method = flow.request.as_ref().map(|r| r.method.as_str()).unwrap_or("-");
        let status = flow.response.as_ref().map(|r| r.status_code).unwrap_or(0);
        out.push_str(&format!(
            "| `{}` | `{}` | {} | `{}` | {} |\n",
            flow.display_protocol(),
            method,
            if status > 0 {
                status.to_string()
            } else {
                "-".into()
            },
            flow.display_host(),
            flow.total_bytes()
        ));
    }
    out
}
