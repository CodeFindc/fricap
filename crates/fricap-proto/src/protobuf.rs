use serde::{Deserialize, Serialize};

const MAX_DEPTH: usize = 12;
const MAX_FIELDS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PbValue {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    String(String),
    Message(Vec<DecodedPbField>),
    BytesHex(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedPbField {
    pub field_number: u32,
    pub wire_type: u8,
    pub value: PbValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcFrame {
    pub compressed: bool,
    pub length: usize,
    pub fields: Vec<DecodedPbField>,
    pub raw_hex_preview: String,
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *data.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

/// Decodes raw Protobuf wire bytes into a recursive field tree without requiring `.proto` schemas.
pub fn decode_protobuf(data: &[u8]) -> Result<Vec<DecodedPbField>, String> {
    decode_pb_inner(data, 0)
}

fn decode_pb_inner(data: &[u8], depth: usize) -> Result<Vec<DecodedPbField>, String> {
    if depth > MAX_DEPTH {
        return Err("max protobuf nesting depth exceeded".to_string());
    }
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if fields.len() >= MAX_FIELDS {
            break;
        }
        let tag = read_varint(data, &mut pos).ok_or_else(|| "truncated varint tag".to_string())?;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_number == 0 || field_number > 536_870_911 {
            return Err(format!("invalid field number {field_number}"));
        }
        let value = match wire_type {
            0 => {
                let v = read_varint(data, &mut pos).ok_or_else(|| "truncated varint".to_string())?;
                PbValue::Varint(v)
            }
            1 => {
                if pos + 8 > data.len() {
                    return Err("truncated fixed64".to_string());
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&data[pos..pos + 8]);
                pos += 8;
                PbValue::Fixed64(u64::from_le_bytes(arr))
            }
            2 => {
                let len = read_varint(data, &mut pos)
                    .ok_or_else(|| "truncated length prefix".to_string())?
                    as usize;
                if pos.saturating_add(len) > data.len() || len > 4 * 1024 * 1024 {
                    return Err("invalid length-delimited field".to_string());
                }
                let slice = &data[pos..pos + len];
                pos += len;
                if !slice.is_empty() {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t') {
                            PbValue::String(s.chars().take(512).collect())
                        } else if let Ok(nested) = decode_pb_inner(slice, depth + 1) {
                            if !nested.is_empty() {
                                PbValue::Message(nested)
                            } else {
                                PbValue::BytesHex(hex::encode(&slice[..slice.len().min(64)]))
                            }
                        } else {
                            PbValue::BytesHex(hex::encode(&slice[..slice.len().min(64)]))
                        }
                    } else if let Ok(nested) = decode_pb_inner(slice, depth + 1) {
                        if !nested.is_empty() {
                            PbValue::Message(nested)
                        } else {
                            PbValue::BytesHex(hex::encode(&slice[..slice.len().min(64)]))
                        }
                    } else {
                        PbValue::BytesHex(hex::encode(&slice[..slice.len().min(64)]))
                    }
                } else {
                    PbValue::String(String::new())
                }
            }
            5 => {
                if pos + 4 > data.len() {
                    return Err("truncated fixed32".to_string());
                }
                let mut arr = [0u8; 4];
                arr.copy_from_slice(&data[pos..pos + 4]);
                pos += 4;
                PbValue::Fixed32(u32::from_le_bytes(arr))
            }
            other => return Err(format!("unsupported wire type {other}")),
        };
        fields.push(DecodedPbField {
            field_number,
            wire_type,
            value,
        });
    }
    Ok(fields)
}

/// Splits gRPC length-prefixed 5-byte frames and attempts schema-less Protobuf decoding.
pub fn decode_grpc_frames(data: &[u8]) -> Vec<GrpcFrame> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let compressed = data[pos] != 0;
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        pos += 5;
        if pos.saturating_add(len) > data.len() {
            break;
        }
        let payload = &data[pos..pos + len];
        pos += len;
        let fields = if !compressed {
            decode_protobuf(payload).unwrap_or_default()
        } else {
            Vec::new()
        };
        frames.push(GrpcFrame {
            compressed,
            length: len,
            fields,
            raw_hex_preview: hex::encode(&payload[..payload.len().min(64)]),
        });
    }
    frames
}

/// Heuristic check for raw non-gRPC Protobuf payloads.
pub fn looks_like_protobuf(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    // Exclude obvious JSON/HTML/HTTP text.
    if matches!(data[0], b'{' | b'[' | b'<' | b'H' | b'G' | b'P') && data.iter().take(16).all(|b| b.is_ascii()) {
        return false;
    }
    match decode_protobuf(data) {
        Ok(fields) => !fields.is_empty() && fields.iter().all(|f| f.field_number <= 10_000),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nested_protobuf_and_grpc_frame() {
        // field 1 = string "alice" (0x0a 0x05 "alice"), field 2 = varint 42 (0x10 0x2a)
        let pb = b"\x0a\x05alice\x10\x2a";
        let fields = decode_protobuf(pb).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].field_number, 1);
        assert!(matches!(&fields[0].value, PbValue::String(s) if s == "alice"));
        assert!(matches!(fields[1].value, PbValue::Varint(42)));

        let mut grpc = vec![0u8, 0, 0, 0, pb.len() as u8];
        grpc.extend_from_slice(pb);
        let frames = decode_grpc_frames(&grpc);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].fields.len(), 2);
    }
}
