use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WsOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Reserved(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsFrame {
    pub direction: String, // "read" | "write"
    pub fin: bool,
    pub opcode: WsOpcode,
    pub masked: bool,
    pub payload_len: usize,
    pub preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    pub timestamp: f64,
}

/// Decodes RFC 6455 WebSocket frames from a direction buffer.
pub fn decode_ws_frames(raw: &[u8], direction: &str, timestamp: f64) -> Vec<WsFrame> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos + 2 <= raw.len() {
        let b0 = raw[pos];
        let b1 = raw[pos + 1];
        let fin = (b0 & 0x80) != 0;
        let opcode = match b0 & 0x0F {
            0 => WsOpcode::Continuation,
            1 => WsOpcode::Text,
            2 => WsOpcode::Binary,
            8 => WsOpcode::Close,
            9 => WsOpcode::Ping,
            10 => WsOpcode::Pong,
            other => WsOpcode::Reserved(other),
        };
        let masked = (b1 & 0x80) != 0;
        let len7 = (b1 & 0x7F) as usize;
        pos += 2;

        let payload_len = match len7 {
            126 => {
                if pos + 2 > raw.len() {
                    break;
                }
                let l = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
                pos += 2;
                l
            }
            127 => {
                if pos + 8 > raw.len() {
                    break;
                }
                let l = u64::from_be_bytes([
                    raw[pos],
                    raw[pos + 1],
                    raw[pos + 2],
                    raw[pos + 3],
                    raw[pos + 4],
                    raw[pos + 5],
                    raw[pos + 6],
                    raw[pos + 7],
                ]) as usize;
                pos += 8;
                l
            }
            n => n,
        };

        if payload_len > 16 * 1024 * 1024 {
            break;
        }
        let mask_key = if masked {
            if pos + 4 > raw.len() {
                break;
            }
            let k = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
            pos += 4;
            Some(k)
        } else {
            None
        };

        if pos + payload_len > raw.len() {
            break;
        }
        let mut payload = raw[pos..pos + payload_len].to_vec();
        if let Some(k) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= k[i & 3];
            }
        }
        pos += payload_len;

        let close_code = if opcode == WsOpcode::Close && payload.len() >= 2 {
            Some(u16::from_be_bytes([payload[0], payload[1]]))
        } else {
            None
        };

        let preview = match opcode {
            WsOpcode::Text => {
                let s = String::from_utf8_lossy(&payload);
                s.chars().take(512).collect()
            }
            WsOpcode::Close if payload.len() > 2 => String::from_utf8_lossy(&payload[2..])
                .chars()
                .take(128)
                .collect(),
            _ => {
                let take = payload.len().min(64);
                hex::encode(&payload[..take])
            }
        };

        frames.push(WsFrame {
            direction: direction.to_string(),
            fin,
            opcode,
            masked,
            payload_len,
            preview,
            close_code,
            timestamp,
        });
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_masked_client_text_frame() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let msg = b"Hello";
        let mut raw = vec![0x81, 0x80 | (msg.len() as u8)];
        raw.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            raw.push(b ^ mask[i & 3]);
        }
        let frames = decode_ws_frames(&raw, "write", 1.0);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].opcode, WsOpcode::Text);
        assert!(frames[0].masked);
        assert_eq!(frames[0].preview, "Hello");
    }
}
