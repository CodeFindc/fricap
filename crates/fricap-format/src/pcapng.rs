//! PCAPNG writer supporting:
//! - Standard Section Header Block (SHB), Interface Description Block (IDB),
//!   Enhanced Packet Block (EPB).
//! - Standard Decryption Secrets Block (DSB, block type `0x0000000A`,
//!   secrets type `TLSK` = `0x544c534b`) so Wireshark automatically decrypts
//!   captured TLS / HTTP2 / QUIC streams on open.
//! - Synthetic plaintext IPv4/IPv6 + TCP framing for decrypted `Flow` records.
//! - Raw `.pcap` -> `.pcapng` conversion wrapping `tcpdump` captures + `keys.log`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{anyhow, Result};
use fricap_proto::Flow;

pub const BLOCK_SHB: u32 = 0x0A0D_0D0A;
pub const BLOCK_IDB: u32 = 0x0000_0001;
pub const BLOCK_EPB: u32 = 0x0000_0006;
pub const BLOCK_DSB: u32 = 0x0000_000A;

pub const LINKTYPE_ETHERNET: u16 = 1;
pub const LINKTYPE_RAW: u16 = 101;
pub const SECRETS_TYPE_TLS_KEY_LOG: u32 = 0x544C_534B; // "TLSK"

fn pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn wrap_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let pad = pad4(body.len());
    let total_len = (12 + body.len() + pad) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + pad, 0);
    out.extend_from_slice(&total_len.to_le_bytes());
    out
}

pub fn build_shb(user_appl: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
    body.extend_from_slice(&1u16.to_le_bytes()); // major version
    body.extend_from_slice(&0u16.to_le_bytes()); // minor version
    body.extend_from_slice(&(-1i64).to_le_bytes()); // section length unspecified
    // Option: shb_userappl (code 4)
    if !user_appl.is_empty() {
        let b = user_appl.as_bytes();
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&(b.len() as u16).to_le_bytes());
        body.extend_from_slice(b);
        body.resize(body.len() + pad4(b.len()), 0);
        // opt_endofopt
        body.extend_from_slice(&0u32.to_le_bytes());
    }
    wrap_block(BLOCK_SHB, &body)
}

pub fn build_idb(link_type: u16, snap_len: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&link_type.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&snap_len.to_le_bytes());
    wrap_block(BLOCK_IDB, &body)
}

pub fn build_dsb_block(secrets_type: u32, secrets_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + secrets_bytes.len() + 4);
    body.extend_from_slice(&secrets_type.to_le_bytes());
    body.extend_from_slice(&(secrets_bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(secrets_bytes);
    body.resize(body.len() + pad4(secrets_bytes.len()), 0);
    wrap_block(BLOCK_DSB, &body)
}

pub fn build_epb(interface_id: u32, timestamp_us: u64, packet_data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(20 + packet_data.len() + 4);
    body.extend_from_slice(&interface_id.to_le_bytes());
    body.extend_from_slice(&((timestamp_us >> 32) as u32).to_le_bytes());
    body.extend_from_slice(&((timestamp_us & 0xFFFF_FFFF) as u32).to_le_bytes());
    body.extend_from_slice(&(packet_data.len() as u32).to_le_bytes());
    body.extend_from_slice(&(packet_data.len() as u32).to_le_bytes());
    body.extend_from_slice(packet_data);
    body.resize(body.len() + pad4(packet_data.len()), 0);
    wrap_block(BLOCK_EPB, &body)
}

pub struct PcapngWriter {
    file: BufWriter<File>,
    seq_state: HashMap<String, (u32, u32)>,
}

impl PcapngWriter {
    pub fn create_synthetic(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = BufWriter::with_capacity(64 * 1024, File::create(p)?);
        file.write_all(&build_shb("friCap (friTap Rust/KernelSU)"))?;
        file.write_all(&build_idb(LINKTYPE_RAW, 262_144))?;
        Ok(Self {
            file,
            seq_state: HashMap::new(),
        })
    }

    pub fn write_keylog_dsb(&mut self, keylog_lines: &[String]) -> Result<()> {
        if keylog_lines.is_empty() {
            return Ok(());
        }
        let mut text = keylog_lines.join("\n");
        if !text.ends_with('\n') {
            text.push('\n');
        }
        self.file
            .write_all(&build_dsb_block(SECRETS_TYPE_TLS_KEY_LOG, text.as_bytes()))?;
        Ok(())
    }

    /// Writes decrypted chunks of a `Flow` as synthetic IPv4/IPv6 + TCP packets.
    pub fn write_flow_plaintext(&mut self, flow: &Flow) -> Result<()> {
        let conn_key = if !flow.connection_id.is_empty() {
            flow.connection_id.clone()
        } else {
            format!("{}:{}->{}:{}", flow.src_addr, flow.src_port, flow.dst_addr, flow.dst_port)
        };
        for chunk in &flow.chunks {
            if chunk.data.is_empty() {
                continue;
            }
            let is_write = chunk.direction == "write";
            let (s_ip, s_port, d_ip, d_port) = if is_write {
                (&flow.src_addr, flow.src_port, &flow.dst_addr, flow.dst_port)
            } else {
                (&flow.dst_addr, flow.dst_port, &flow.src_addr, flow.src_port)
            };
            let entry = self.seq_state.entry(conn_key.clone()).or_insert((1, 1));
            let (seq, ack) = if is_write {
                let s = entry.0;
                entry.0 = entry.0.wrapping_add(chunk.data.len() as u32);
                (s, entry.1)
            } else {
                let s = entry.1;
                entry.1 = entry.1.wrapping_add(chunk.data.len() as u32);
                (s, entry.0)
            };
            let pkt = build_raw_tcp_packet(s_ip, s_port, d_ip, d_port, seq, ack, &chunk.data);
            let ts_us = (chunk.timestamp * 1_000_000.0) as u64;
            self.file.write_all(&build_epb(0, ts_us, &pkt))?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        Ok(())
    }
}

fn build_raw_tcp_packet(
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // data offset = 5 (20 bytes)
    tcp.push(0x18); // PSH + ACK
    tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent ptr
    tcp.extend_from_slice(payload);

    if let (Ok(s4), Ok(d4)) = (src_ip.parse::<Ipv4Addr>(), dst_ip.parse::<Ipv4Addr>()) {
        let total_len = (20 + tcp.len()) as u16;
        let mut ip = Vec::with_capacity(20 + tcp.len());
        ip.push(0x45); // IPv4, IHL=5
        ip.push(0); // TOS
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&0u16.to_le_bytes()); // id
        ip.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
        ip.push(64); // TTL
        ip.push(6); // TCP
        ip.extend_from_slice(&0u16.to_be_bytes()); // header checksum
        ip.extend_from_slice(&s4.octets());
        ip.extend_from_slice(&d4.octets());
        ip.extend_from_slice(&tcp);
        ip
    } else if let (Ok(s6), Ok(d6)) = (src_ip.parse::<Ipv6Addr>(), dst_ip.parse::<Ipv6Addr>()) {
        let mut ip = Vec::with_capacity(40 + tcp.len());
        ip.extend_from_slice(&[0x60, 0, 0, 0]);
        ip.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        ip.push(6); // next header = TCP
        ip.push(64); // hop limit
        ip.extend_from_slice(&s6.octets());
        ip.extend_from_slice(&d6.octets());
        ip.extend_from_slice(&tcp);
        ip
    } else {
        // Fallback loopback IPv4 header
        let total_len = (20 + tcp.len()) as u16;
        let mut ip = Vec::with_capacity(20 + tcp.len());
        ip.extend_from_slice(&[0x45, 0]);
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0, 64, 6, 0, 0]);
        ip.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
        ip.extend_from_slice(&tcp);
        ip
    }
}

/// Converts a classic `.pcap` (produced by `tcpdump`) into a self-decrypting `.pcapng`
/// by streaming packet-by-packet (O(1) RAM) and embedding a standard `DSB` block
/// containing NSS `SSLKEYLOGFILE` secrets.
pub fn wrap_pcap_with_keylog_to_pcapng(
    pcap_path: impl AsRef<Path>,
    keylog_bytes: &[u8],
    out_path: impl AsRef<Path>,
) -> Result<usize> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(pcap_path.as_ref())?);
    let mut global_hdr = [0u8; 24];
    reader
        .read_exact(&mut global_hdr)
        .map_err(|_| anyhow!("pcap file too short (< 24 bytes)"))?;
    let magic = &global_hdr[0..4];
    let (little, nanos) = match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] => (true, false),
        [0xA1, 0xB2, 0xC3, 0xD4] => (false, false),
        [0x4D, 0x3C, 0xB2, 0xA1] => (true, true),
        [0xA1, 0xB2, 0x3C, 0x4D] => (false, true),
        _ => return Err(anyhow!("unrecognized classic pcap magic")),
    };
    let read_u32 = |s: &[u8]| -> u32 {
        let a: [u8; 4] = s.try_into().unwrap();
        if little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    let snaplen = read_u32(&global_hdr[16..20]);
    let network = read_u32(&global_hdr[20..24]) as u16;

    let mut out = BufWriter::with_capacity(64 * 1024, File::create(out_path.as_ref())?);
    out.write_all(&build_shb("friCap self-decrypting capture"))?;
    out.write_all(&build_idb(network, snaplen))?;
    if !keylog_bytes.is_empty() {
        out.write_all(&build_dsb_block(SECRETS_TYPE_TLS_KEY_LOG, keylog_bytes))?;
    }

    let mut rec_hdr = [0u8; 16];
    let mut pkt_buf = Vec::with_capacity(4096);
    let mut count = 0usize;
    loop {
        if reader.read_exact(&mut rec_hdr).is_err() {
            break;
        }
        let ts_sec = read_u32(&rec_hdr[0..4]) as u64;
        let ts_sub = read_u32(&rec_hdr[4..8]) as u64;
        let incl_len = read_u32(&rec_hdr[8..12]) as usize;
        // Guard against corrupt packet header (> 16 MiB single packet)
        if incl_len > 16 * 1024 * 1024 {
            break;
        }
        pkt_buf.resize(incl_len, 0);
        if reader.read_exact(&mut pkt_buf).is_err() {
            break;
        }
        let ts_us = if nanos {
            ts_sec * 1_000_000 + ts_sub / 1_000
        } else {
            ts_sec * 1_000_000 + ts_sub
        };
        out.write_all(&build_epb(0, ts_us, &pkt_buf))?;
        count += 1;
    }
    out.flush()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_dsb_pcapng_block() {
        let secret = b"CLIENT_RANDOM 0011 2233\n";
        let blk = build_dsb_block(SECRETS_TYPE_TLS_KEY_LOG, secret);
        assert_eq!(u32::from_le_bytes(blk[0..4].try_into().unwrap()), BLOCK_DSB);
        let total = u32::from_le_bytes(blk[4..8].try_into().unwrap()) as usize;
        assert_eq!(total, blk.len());
        assert_eq!(total % 4, 0);
        // Trailing total length must match leading total length
        assert_eq!(
            u32::from_le_bytes(blk[blk.len() - 4..].try_into().unwrap()) as usize,
            total
        );
        assert_eq!(
            u32::from_le_bytes(blk[8..12].try_into().unwrap()),
            SECRETS_TYPE_TLS_KEY_LOG
        );
    }
}
