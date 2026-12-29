use bytes::Bytes;
use serde_json::{json, Value};

use crate::config::AgentConfig;
use crate::events::{AgentEvent, CallerStackEvent, DatalogEvent, LifecycleEvent, RequestContextEvent};

/// Blocking startup handshake request sent by `agent/fritap_agent.ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeRequest {
    ConfigBatch,
    Anti,
    /// Legacy single-field handshake fallbacks (for older bundles).
    Legacy(String),
}

/// Classification of a raw Frida script `message` JSON envelope.
#[derive(Debug)]
pub enum AgentEnvelope {
    Handshake(HandshakeRequest),
    RpcResponse {
        id: u64,
        status: String,
        result: Value,
    },
    Event(AgentEvent),
    DetachProgress(Value),
    Ignore,
}

/// Builds the reply JSON for `config_batch`.
pub fn config_batch_reply_json(cfg: &AgentConfig) -> String {
    json!({
        "type": "config_batch",
        "payload": cfg.to_wire_payload(),
    })
    .to_string()
}

/// Builds the reply JSON for the terminal `anti` -> `antiroot` handshake.
pub fn anti_reply_json(anti_root: bool) -> String {
    json!({
        "type": "antiroot",
        "payload": anti_root,
    })
    .to_string()
}

/// Builds a legacy single-field reply if an older agent bundle requests it.
pub fn legacy_reply_json(channel: &str, cfg: &AgentConfig) -> String {
    let payload: Value = match channel {
        "experimental" => Value::Bool(cfg.experimental),
        "defaultFD" => Value::Bool(cfg.default_fd),
        "socket_tracing" => Value::Bool(cfg.socket_tracing),
        "pattern_hooking" => cfg.patterns.clone().map(Value::String).unwrap_or(Value::Null),
        "offset_hooking" => cfg.offsets.clone().map(Value::String).unwrap_or(Value::Null),
        "install_lsass_hook" => Value::Bool(cfg.install_lsass_hook),
        "protocol_select" => Value::String(cfg.protocol_select.clone()),
        "library_scan" => cfg.library_scan.clone().unwrap_or(Value::Null),
        "use_modern" => Value::Bool(cfg.use_modern),
        _ => Value::Null,
    };
    json!({ "type": channel, "payload": payload }).to_string()
}

/// Builds a Frida RPC call envelope for `rpc.exports.gracefulDetach()`.
/// Note: Frida 17 exposes JS camelCase `gracefulDetach` over the wire.
pub fn build_graceful_detach_rpc(rpc_id: u64) -> String {
    json!(["frida:rpc", rpc_id, "call", "gracefulDetach", []]).to_string()
}

/// Checks if a parsed envelope is an RPC response matching `expected_id`.
pub fn is_rpc_response_for(env: &AgentEnvelope, expected_id: u64) -> bool {
    matches!(env, AgentEnvelope::RpcResponse { id, .. } if *id == expected_id)
}

/// Parses a raw Frida `message` JSON string + optional binary `GBytes` payload.
pub fn parse_agent_envelope(message_json: &str, data: Bytes) -> AgentEnvelope {
    let Ok(root) = serde_json::from_str::<Value>(message_json) else {
        return AgentEnvelope::Ignore;
    };

    let msg_type = root.get("type").and_then(Value::as_str).unwrap_or("");
    if msg_type == "error" {
        let description = root
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("unknown script error")
            .to_string();
        let stack = root
            .get("stack")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        return AgentEnvelope::Event(AgentEvent::ScriptError { description, stack });
    }

    if msg_type != "send" {
        return AgentEnvelope::Ignore;
    }

    let Some(payload) = root.get("payload") else {
        return AgentEnvelope::Ignore;
    };

    // 1. Frida RPC reply: ["frida:rpc", id, "ok"|"error", result]
    if let Some(arr) = payload.as_array() {
        if arr.len() >= 3 && arr[0].as_str() == Some("frida:rpc") {
            let id = arr[1].as_u64().unwrap_or(0);
            let status = arr[2].as_str().unwrap_or("error").to_string();
            let result = arr.get(3).cloned().unwrap_or(Value::Null);
            return AgentEnvelope::RpcResponse { id, status, result };
        }
        return AgentEnvelope::Ignore;
    }

    // 2. Startup handshake strings
    if let Some(s) = payload.as_str() {
        return match s {
            "config_batch" => AgentEnvelope::Handshake(HandshakeRequest::ConfigBatch),
            "anti" => AgentEnvelope::Handshake(HandshakeRequest::Anti),
            "experimental" | "defaultFD" | "socket_tracing" | "pattern_hooking"
            | "offset_hooking" | "install_lsass_hook" | "protocol_select" | "library_scan"
            | "use_modern" => AgentEnvelope::Handshake(HandshakeRequest::Legacy(s.to_string())),
            _ => AgentEnvelope::Event(AgentEvent::Console {
                level: "info".to_string(),
                text: s.to_string(),
            }),
        };
    }

    // 3. Structured object messages
    let Some(obj) = payload.as_object() else {
        return AgentEnvelope::Ignore;
    };

    if let Some(progress) = obj.get("detach_progress") {
        return AgentEnvelope::DetachProgress(progress.clone());
    }

    let Some(ct) = obj.get("contentType").and_then(Value::as_str) else {
        return AgentEnvelope::Ignore;
    };

    let protocol = obj
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("tls")
        .to_string();

    let event = match ct {
        "keylog" => AgentEvent::Keylog {
            protocol,
            line: obj
                .get("keylog")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "datalog" => {
            if let Ok(mut ev) = serde_json::from_value::<DatalogEvent>(payload.clone()) {
                ev.data = data;
                AgentEvent::Datalog(ev)
            } else {
                AgentEvent::Unknown {
                    content_type: ct.to_string(),
                    raw: payload.clone(),
                }
            }
        }
        "connection_lifecycle" => {
            if let Ok(ev) = serde_json::from_value::<LifecycleEvent>(payload.clone()) {
                AgentEvent::Lifecycle(ev)
            } else {
                AgentEvent::Unknown {
                    content_type: ct.to_string(),
                    raw: payload.clone(),
                }
            }
        }
        "library_detected" => AgentEvent::LibraryDetected {
            protocol,
            library: obj
                .get("library")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            message: obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            path: obj
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "anti_tamper_detected" => AgentEvent::AntiTamperDetected {
            raw: payload.clone(),
        },
        "platform_report" => AgentEvent::PlatformReport {
            platform: obj
                .get("platform")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            target: obj
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            probe: obj.get("probe").and_then(Value::as_bool).unwrap_or(false),
            abi: obj.get("abi").and_then(Value::as_u64).unwrap_or(0) as u32,
        },
        "agent_ready" => AgentEvent::AgentReady,
        "caller_stack" => {
            if let Ok(ev) = serde_json::from_value::<CallerStackEvent>(payload.clone()) {
                AgentEvent::CallerStack(ev)
            } else {
                AgentEvent::Unknown {
                    content_type: ct.to_string(),
                    raw: payload.clone(),
                }
            }
        }
        "request_context" => {
            if let Ok(ev) = serde_json::from_value::<RequestContextEvent>(payload.clone()) {
                AgentEvent::RequestContext(ev)
            } else {
                AgentEvent::Unknown {
                    content_type: ct.to_string(),
                    raw: payload.clone(),
                }
            }
        }
        "console" => AgentEvent::Console {
            level: "info".to_string(),
            text: obj
                .get("console")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "console_dev" => AgentEvent::Console {
            level: "dev".to_string(),
            text: obj
                .get("console_dev")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "console_debug" | "console_info" | "console_warn" | "console_error" => {
            let level = ct.strip_prefix("console_").unwrap_or("info").to_string();
            let text = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            AgentEvent::Console { level, text }
        }
        "netlog" | "socket_trace" => AgentEvent::Netlog {
            raw: payload.clone(),
        },
        "ohttp_plaintext" => AgentEvent::OhttpPlaintext {
            direction: obj
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            source: obj
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            data,
        },
        "ssh_key" | "ssh_keylog" | "ssh_newkeys" | "ipsec_child_sa_keys" | "ipsec_ike_keys"
        | "ipsec_esp_keys" | "mtproto_key" | "telegram_e2e_key" | "telegram_e2e_plaintext"
        | "private_key_material" | "private_plaintext" => AgentEvent::OtherKeyMaterial {
            content_type: ct.to_string(),
            protocol,
            raw: payload.clone(),
        },
        "plaintext_api_learned" | "module_offsets_learned" => AgentEvent::LearnedOffsets {
            content_type: ct.to_string(),
            raw: payload.clone(),
        },
        "error" => AgentEvent::ScriptError {
            description: obj
                .get("message")
                .or_else(|| obj.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("agent error")
                .to_string(),
            stack: String::new(),
        },
        _ => AgentEvent::Unknown {
            content_type: ct.to_string(),
            raw: payload.clone(),
        },
    };

    AgentEnvelope::Event(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_handshakes_and_rpc() {
        assert!(matches!(
            parse_agent_envelope(r#"{"type":"send","payload":"config_batch"}"#, Bytes::new()),
            AgentEnvelope::Handshake(HandshakeRequest::ConfigBatch)
        ));
        assert!(matches!(
            parse_agent_envelope(r#"{"type":"send","payload":"anti"}"#, Bytes::new()),
            AgentEnvelope::Handshake(HandshakeRequest::Anti)
        ));
        let rpc = parse_agent_envelope(
            r#"{"type":"send","payload":["frida:rpc",42,"ok",{"repeat":false}]}"#,
            Bytes::new(),
        );
        assert!(is_rpc_response_for(&rpc, 42));
        assert!(!is_rpc_response_for(&rpc, 7));
    }

    #[test]
    fn parses_datalog_with_binary_payload() {
        let msg = r#"{"type":"send","payload":{"contentType":"datalog","protocol":"tls","function":"SSL_write","src_addr":16777343,"dst_addr":134744072,"src_port":51234,"dst_port":443,"ss_family":"AF_INET","ssl_session_id":"abc","client_random":"deadbeef"}}"#;
        let data = Bytes::from_static(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        match parse_agent_envelope(msg, data.clone()) {
            AgentEnvelope::Event(AgentEvent::Datalog(ev)) => {
                assert_eq!(ev.function, "SSL_write");
                assert_eq!(ev.dst_port, 443);
                assert_eq!(ev.data, data);
            }
            other => panic!("unexpected envelope: {other:?}"),
        }
    }

    #[test]
    fn parses_platform_report_abi_3() {
        let msg = r#"{"type":"send","payload":{"contentType":"platform_report","platform":"Android","target":"com.example.app","probe":true,"abi":3}}"#;
        match parse_agent_envelope(msg, Bytes::new()) {
            AgentEnvelope::Event(AgentEvent::PlatformReport {
                platform,
                target,
                probe,
                abi,
            }) => {
                assert_eq!(platform, "Android");
                assert_eq!(target, "com.example.app");
                assert!(probe);
                assert_eq!(abi, 3);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn config_batch_contains_all_core_fields() {
        let cfg = AgentConfig::default();
        let json_str = config_batch_reply_json(&cfg);
        let v: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["type"], "config_batch");
        let p = v["payload"].as_object().unwrap();
        for key in [
            "offsets",
            "patterns",
            "socket_tracing",
            "defaultFD",
            "pcap_enabled",
            "keylog_enabled",
            "experimental",
            "protocol_select",
            "install_lsass_hook",
            "use_modern",
            "library_scan",
            "library_scan_enabled",
            "ohttp_enabled",
            "quic_capture_mode",
            "quic_only",
            "quic_egress_headers_layer",
            "debug_output",
            "no_loader_hook",
            "spawned",
            "lean_wine",
            "stealth_loader",
            "pairip_safe",
            "probe",
            "force_anchor_locator",
            "attribute_sdk",
            "full_capture",
            "extensions",
            "learned_plaintext",
        ] {
            assert!(p.contains_key(key), "missing config_batch key: {key}");
        }
    }
}
