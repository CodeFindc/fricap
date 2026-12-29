use serde_json::{json, Map};

use fricap_proto::{
    decode_grpc_frames, decode_protobuf, looks_like_protobuf, Finding, Flow, PbValue, Severity,
};

fn max_depth_and_field(fields: &[fricap_proto::DecodedPbField], depth: usize) -> (usize, u32) {
    let mut md = depth;
    let mut mf = 0u32;
    for f in fields {
        mf = mf.max(f.field_number);
        if let PbValue::Message(ref nested) = f.value {
            let (nd, nf) = max_depth_and_field(nested, depth + 1);
            md = md.max(nd);
            mf = mf.max(nf);
        }
    }
    (md, mf)
}

pub fn scan_flow(flow: &Flow) -> Vec<Finding> {
    let mut out = Vec::new();
    let check_part = |is_req: bool, ct: &str, body: &[u8], out: &mut Vec<Finding>| {
        if body.is_empty() {
            return;
        }
        let ct_lower = ct.to_ascii_lowercase();
        let loc = if is_req { "request.body" } else { "response.body" };
        if ct_lower.contains("grpc") {
            let frames = decode_grpc_frames(body);
            let mut evidence = Map::new();
            evidence.insert("location".into(), json!(loc));
            evidence.insert("frames".into(), json!(frames.len()));
            let mut metadata = Map::new();
            metadata.insert("category".into(), json!("protocol"));
            out.push(Finding {
                severity: Severity::Info,
                title: "gRPC Protobuf 端点".to_string(),
                description: format!("在 {loc} 解码 {} 个 gRPC 帧", frames.len()),
                source: "protobuf".to_string(),
                flow_id: flow.flow_id.clone(),
                confidence: 1.0,
                timestamp: flow.started,
                evidence,
                metadata,
            });
            for fr in &frames {
                let (depth, max_field) = max_depth_and_field(&fr.fields, 1);
                if depth > 10 || max_field > 1000 {
                    let mut metadata = Map::new();
                    metadata.insert("category".into(), json!("protocol"));
                    out.push(Finding {
                        severity: Severity::Medium,
                        title: "Protobuf 异常深层或高编号字段".to_string(),
                        description: format!("最大嵌套层级 {depth}，最大字段号 {max_field}"),
                        source: "protobuf".to_string(),
                        flow_id: flow.flow_id.clone(),
                        confidence: 0.8,
                        timestamp: flow.started,
                        evidence: Map::new(),
                        metadata,
                    });
                }
            }
        } else if ct_lower.contains("protobuf") || looks_like_protobuf(body) {
            if let Ok(fields) = decode_protobuf(body) {
                let mut evidence = Map::new();
                evidence.insert("location".into(), json!(loc));
                evidence.insert("top_level_fields".into(), json!(fields.len()));
                let mut metadata = Map::new();
                metadata.insert("category".into(), json!("protocol"));
                out.push(Finding {
                    severity: Severity::Info,
                    title: "解码原始 Protobuf 载荷".to_string(),
                    description: format!("在 {loc} 解析出 {} 个顶层字段", fields.len()),
                    source: "protobuf".to_string(),
                    flow_id: flow.flow_id.clone(),
                    confidence: 0.85,
                    timestamp: flow.started,
                    evidence,
                    metadata,
                });
            }
        }
    };

    if let Some(ref req) = flow.request {
        check_part(true, &req.content_type, &req.body, &mut out);
    }
    if let Some(ref resp) = flow.response {
        check_part(false, &resp.content_type, &resp.body, &mut out);
    }
    out
}
