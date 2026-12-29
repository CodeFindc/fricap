use std::net::{Ipv4Addr, Ipv6Addr};

use fricap_frida::events::AddrField;

const SSL_READ: &[&str] = &[
    "SSL_read",
    "SSL_read_ex",
    "wolfSSL_read",
    "gnutls_record_recv",
    "mbedtls_ssl_read",
    "s2n_recv",
    "matrixSslReceivedData",
    "NSS_read",
    "PR_Read",
    "PR_Recv",
    "readApplicationData",
    "Full_read",
    "SSLRead",
    "DecryptMessage",
    "Go_Conn_Read",
    "quiche_stream_recv",
    "quiche_conn_stream_recv",
    "quiche_dgram_recv",
    "msquic_stream_recv",
    "QuicSpdyStream_Readv",
    "QuicStream_Readv",
    "QuicStreamSequencer_Readv",
    "QuicSpdyStream_OnDataFramePayload",
    "QuicSpdyStream_OnHeadersDecoded",
    "QuicStreamSequencer_OnStreamFrame",
    "neqo_read_response_data",
    "neqo_http3conn_read_response_data",
    "ssh_packet_read_poll2",
    "mtproto_decrypt",
    "SessionCipher.decrypt",
    "GroupCipher.decrypt",
    "SealedSessionCipher.decrypt",
];

const SSL_WRITE: &[&str] = &[
    "SSL_write",
    "SSL_write_ex",
    "wolfSSL_write",
    "gnutls_record_send",
    "mbedtls_ssl_write",
    "s2n_send",
    "matrixSslEncodeWritebuf",
    "NSS_write",
    "PR_Write",
    "PR_Send",
    "writeApplicationData",
    "Full_write",
    "SSLWrite",
    "EncryptMessage",
    "Go_Conn_Write",
    "quiche_stream_send",
    "quiche_conn_stream_send",
    "quiche_dgram_send",
    "msquic_stream_send",
    "QuicSpdyStream_WriteOrBufferBody",
    "QuicSpdyStream_WriteHeaders",
    "QuicChromiumClientStream_WriteHeaders",
    "QuicSpdySession_WriteHeadersOnHeadersStream",
    "neqo_send_request_body",
    "neqo_http3conn_send_request_body",
    "ssh_packet_send2",
    "mtproto_encrypt",
];

pub fn is_read_function(function: &str) -> bool {
    let base = function.split('(').next().unwrap_or(function).trim();
    if SSL_READ.contains(&base) {
        return true;
    }
    if SSL_WRITE.contains(&base) {
        return false;
    }
    let lower = base.to_ascii_lowercase();
    ["read", "recv", "receive", "decrypt"]
        .iter()
        .any(|hint| lower.contains(hint))
}

pub fn direction_for_function(function: &str, explicit: Option<&str>) -> &'static str {
    match explicit {
        Some("read") => "read",
        Some("write") => "write",
        _ => {
            if is_read_function(function) {
                "read"
            } else {
                "write"
            }
        }
    }
}

/// Converts friTap agent address representations to canonical IP strings.
///
/// Upstream `friTap` sends IPv4 as a big-endian packed `u32` (after `ntohl`), or
/// IPv6 as a 32-char hex string. Strings that are already formatted IPs pass through.
pub fn format_addr(addr: &AddrField, ss_family: &str) -> String {
    match addr {
        AddrField::Int(v) => {
            let ip = Ipv4Addr::from((*v as u32).to_be_bytes());
            ip.to_string()
        }
        AddrField::Text(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            if trimmed.contains('.') || trimmed.contains(':') {
                return trimmed.to_string();
            }
            if ss_family == "AF_INET6" || trimmed.len() == 32 {
                if let Ok(raw) = hex::decode(trimmed) {
                    if raw.len() == 16 {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(&raw);
                        return Ipv6Addr::from(arr).to_string();
                    }
                }
            }
            if let Ok(n) = trimmed.parse::<u32>() {
                return Ipv4Addr::from(n.to_be_bytes()).to_string();
            }
            trimmed.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_ipv6() {
        assert_eq!(
            format_addr(&AddrField::Int(0x7f000001), "AF_INET"),
            "127.0.0.1"
        );
        assert_eq!(
            format_addr(
                &AddrField::Text("20010db8000000000000000000000001".into()),
                "AF_INET6"
            ),
            "2001:db8::1"
        );
        assert_eq!(
            format_addr(&AddrField::Text("10.0.2.16".into()), "AF_INET"),
            "10.0.2.16"
        );
    }

    #[test]
    fn classifies_directions() {
        assert_eq!(direction_for_function("SSL_read", None), "read");
        assert_eq!(direction_for_function("SSL_write", None), "write");
        assert_eq!(direction_for_function("custom_hook", Some("read")), "read");
        assert_eq!(direction_for_function("QuicSpdyStream_WriteHeaders", None), "write");
    }
}
