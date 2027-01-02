#![cfg_attr(not(target_os = "android"), allow(dead_code))]

//! Kernel tracefs uprobe keylog extractor + pure-Rust live AF_PACKET TLS 1.2 / 1.3
//! decryptor for stripped BoringSSL libraries (`libcronet*.so`, `libxwebcore.so`,
//! `libflutter.so`).
//!
//! Architecture (100% kernel-space observation, zero ptrace, zero process injection,
//! zero SELinux policy modification, zero CA certificates):
//! 1. Registers an isolated tracefs instance (`/sys/kernel/tracing/instances/fricap_<id>`)
//!    and attaches kernel `uprobe_events` at each discovered `ssl_log_secret` file offset,
//!    reading `(label, slen, client_random[32], secret[48])` directly from ARM64 registers.
//! 2. Captures raw IPv4/IPv6 TCP packets via Linux `AF_PACKET` (`SOCK_RAW`) with zero
//!    external `tcpdump` dependency (works reliably on Android 17 where static tcpdump hangs).
//! 3. Parses TLS ClientHello (`client_random`, SNI), ServerHello (selected cipher suite &
//!    TLS 1.2 vs 1.3 version), derives AEAD traffic keys using HKDF-Expand-Label (TLS 1.3)
//!    or TLS 1.2 PRF, decrypts `AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305` application
//!    data records in real time, and feeds clean `DatalogEvent` + `Keylog` into `FlowCollector`.

use std::collections::{BTreeMap, HashMap};
#[cfg(not(unix))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use sha2::{Sha256, Sha384};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::backend::{AgentEventWrapper, SessionRuntimeEvent};
use crate::elf_scanner::BoringSslSecretProbe;
use crate::events::{AddrField, AgentEvent, DatalogEvent};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSuite {
    Tls13Aes128GcmSha256,      // 0x1301
    Tls13Aes256GcmSha384,      // 0x1302
    Tls13Chacha20Poly1305Sha256, // 0x1303
    Tls12Aes128GcmSha256,      // 0xc02f, 0xc02b
    Tls12Aes256GcmSha384,      // 0xc030, 0xc02c
    Tls12Chacha20Poly1305Sha256, // 0xcca8, 0xcca9
}

impl CipherSuite {
    fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Tls13Aes128GcmSha256),
            0x1302 => Some(Self::Tls13Aes256GcmSha384),
            0x1303 => Some(Self::Tls13Chacha20Poly1305Sha256),
            0xc02f | 0xc02b | 0x009c => Some(Self::Tls12Aes128GcmSha256),
            0xc030 | 0xc02c | 0x009d => Some(Self::Tls12Aes256GcmSha384),
            0xcca8 | 0xcca9 => Some(Self::Tls12Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    fn is_tls13(self) -> bool {
        matches!(
            self,
            Self::Tls13Aes128GcmSha256
                | Self::Tls13Aes256GcmSha384
                | Self::Tls13Chacha20Poly1305Sha256
        )
    }

    fn is_sha384(self) -> bool {
        matches!(
            self,
            Self::Tls13Aes256GcmSha384 | Self::Tls12Aes256GcmSha384
        )
    }

    fn key_len(self) -> usize {
        match self {
            Self::Tls13Aes128GcmSha256 | Self::Tls12Aes128GcmSha256 => 16,
            _ => 32,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct SecretBundle {
    client_traffic_0: Option<Vec<u8>>,
    server_traffic_0: Option<Vec<u8>>,
    master_secret: Option<Vec<u8>>,
}

#[derive(Default)]
struct KeyStore {
    by_client_random: HashMap<[u8; 32], SecretBundle>,
    version: u64,
}

impl KeyStore {
    fn insert(&mut self, label: &str, client_random: [u8; 32], secret: Vec<u8>) {
        let entry = self.by_client_random.entry(client_random).or_default();
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => entry.client_traffic_0 = Some(secret),
            "SERVER_TRAFFIC_SECRET_0" => entry.server_traffic_0 = Some(secret),
            "CLIENT_RANDOM" => entry.master_secret = Some(secret),
            _ => return,
        }
        self.version = self.version.wrapping_add(1);
        // Bound memory
        if self.by_client_random.len() > 2048 {
            if let Some(k) = self.by_client_random.keys().next().copied() {
                self.by_client_random.remove(&k);
            }
        }
    }

    fn get(&self, cr: &[u8; 32]) -> Option<SecretBundle> {
        self.by_client_random.get(cr).cloned()
    }
}

#[derive(Clone)]
enum AeadCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

struct TrafficKeyState {
    cipher: AeadCipher,
    iv: Vec<u8>, // 12 bytes for TLS 1.3 & TLS 1.2 ChaCha; 4 bytes implicit salt for TLS 1.2 AES-GCM
    seq: u64,
    is_tls13: bool,
    is_chacha: bool,
}

impl TrafficKeyState {
    fn from_tls13_secret(suite: CipherSuite, secret: &[u8]) -> Option<Self> {
        let key = hkdf_expand_label(suite.is_sha384(), secret, b"key", &[], suite.key_len())?;
        let iv = hkdf_expand_label(suite.is_sha384(), secret, b"iv", &[], 12)?;
        let cipher = build_aead(suite, &key)?;
        Some(Self {
            cipher,
            iv,
            seq: 0,
            is_tls13: true,
            is_chacha: matches!(suite, CipherSuite::Tls13Chacha20Poly1305Sha256),
        })
    }

    fn from_tls12_master(
        suite: CipherSuite,
        master: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        is_client: bool,
    ) -> Option<Self> {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(server_random);
        seed.extend_from_slice(client_random);
        let klen = suite.key_len();
        let is_chacha = matches!(suite, CipherSuite::Tls12Chacha20Poly1305Sha256);
        let iv_len = if is_chacha { 12 } else { 4 };
        let total = 2 * klen + 2 * iv_len;
        let kb = tls12_prf(suite.is_sha384(), master, b"key expansion", &seed, total)?;
        let (key, iv) = if is_client {
            (&kb[0..klen], kb[2 * klen..2 * klen + iv_len].to_vec())
        } else {
            (
                &kb[klen..2 * klen],
                kb[2 * klen + iv_len..2 * klen + 2 * iv_len].to_vec(),
            )
        };
        let cipher = build_aead(suite, key)?;
        Some(Self {
            cipher,
            iv,
            seq: 0,
            is_tls13: false,
            is_chacha,
        })
    }

    /// Decrypts a single TLS Application Data record payload (`0x17`), returning plaintext bytes
    /// (for TLS 1.3 returns `Some((inner_content_type, plaintext))`, for TLS 1.2 `(0x17, plaintext)`).
    fn decrypt_record(
        &mut self,
        record_type: u8,
        version: [u8; 2],
        payload: &[u8],
    ) -> Option<(u8, Vec<u8>)> {
        if self.is_tls13 {
            if payload.len() < 17 {
                return None;
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&self.iv[..12]);
            let seq_bytes = self.seq.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= seq_bytes[i];
            }
            let aad = [
                record_type,
                version[0],
                version[1],
                (payload.len() >> 8) as u8,
                (payload.len() & 0xFF) as u8,
            ];
            let ct_len = payload.len() - 16;
            let mut buf = payload[..ct_len].to_vec();
            let tag = &payload[ct_len..];
            aead_decrypt(&self.cipher, &nonce, &aad, &mut buf, tag)?;
            self.seq += 1;

            // Strip TLS 1.3 trailing zero padding and inner content type byte
            while buf.last() == Some(&0) {
                buf.pop();
            }
            let inner_type = buf.pop()?;
            Some((inner_type, buf))
        } else if self.is_chacha {
            if payload.len() < 16 {
                return None;
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&self.iv[..12]);
            let seq_bytes = self.seq.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= seq_bytes[i];
            }
            let ct_len = payload.len() - 16;
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq_bytes);
            aad[8] = record_type;
            aad[9] = version[0];
            aad[10] = version[1];
            aad[11] = (ct_len >> 8) as u8;
            aad[12] = (ct_len & 0xFF) as u8;
            let mut buf = payload[..ct_len].to_vec();
            let tag = &payload[ct_len..];
            aead_decrypt(&self.cipher, &nonce, &aad, &mut buf, tag)?;
            self.seq += 1;
            Some((record_type, buf))
        } else {
            // TLS 1.2 AES-GCM: 8-byte explicit nonce prefix + ciphertext + 16-byte tag
            if payload.len() < 24 {
                return None;
            }
            let mut nonce = [0u8; 12];
            nonce[0..4].copy_from_slice(&self.iv[..4]);
            nonce[4..12].copy_from_slice(&payload[0..8]);
            let ct_len = payload.len() - 8 - 16;
            let seq_bytes = self.seq.to_be_bytes();
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq_bytes);
            aad[8] = record_type;
            aad[9] = version[0];
            aad[10] = version[1];
            aad[11] = (ct_len >> 8) as u8;
            aad[12] = (ct_len & 0xFF) as u8;
            let mut buf = payload[8..8 + ct_len].to_vec();
            let tag = &payload[8 + ct_len..];
            aead_decrypt(&self.cipher, &nonce, &aad, &mut buf, tag)?;
            self.seq += 1;
            Some((record_type, buf))
        }
    }
}

fn build_aead(suite: CipherSuite, key: &[u8]) -> Option<AeadCipher> {
    match suite {
        CipherSuite::Tls13Aes128GcmSha256 | CipherSuite::Tls12Aes128GcmSha256 => {
            Some(AeadCipher::Aes128(Aes128Gcm::new_from_slice(key).ok()?))
        }
        CipherSuite::Tls13Aes256GcmSha384 | CipherSuite::Tls12Aes256GcmSha384 => {
            Some(AeadCipher::Aes256(Aes256Gcm::new_from_slice(key).ok()?))
        }
        CipherSuite::Tls13Chacha20Poly1305Sha256 | CipherSuite::Tls12Chacha20Poly1305Sha256 => {
            Some(AeadCipher::ChaCha(
                ChaCha20Poly1305::new_from_slice(key).ok()?,
            ))
        }
    }
}

fn aead_decrypt(
    cipher: &AeadCipher,
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Option<()> {
    match cipher {
        AeadCipher::Aes128(c) => c
            .decrypt_in_place_detached(nonce.into(), aad, buf, tag.into())
            .ok(),
        AeadCipher::Aes256(c) => c
            .decrypt_in_place_detached(nonce.into(), aad, buf, tag.into())
            .ok(),
        AeadCipher::ChaCha(c) => c
            .decrypt_in_place_detached(nonce.into(), aad, buf, tag.into())
            .ok(),
    }
}

fn hkdf_expand_label(
    sha384: bool,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Option<Vec<u8>> {
    let mut hkdf_label = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push((6 + label.len()) as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    if sha384 {
        let hk = hkdf::Hkdf::<Sha384>::from_prk(secret).ok()?;
        hk.expand(&hkdf_label, &mut out).ok()?;
    } else {
        let hk = hkdf::Hkdf::<Sha256>::from_prk(secret).ok()?;
        hk.expand(&hkdf_label, &mut out).ok()?;
    }
    Some(out)
}

fn tls12_prf(
    sha384: bool,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out_len: usize,
) -> Option<Vec<u8>> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut result = Vec::with_capacity(out_len);
    if sha384 {
        let mut a = hmac_sha384(secret, &full_seed)?;
        while result.len() < out_len {
            let mut input = Vec::with_capacity(a.len() + full_seed.len());
            input.extend_from_slice(&a);
            input.extend_from_slice(&full_seed);
            result.extend_from_slice(&hmac_sha384(secret, &input)?);
            a = hmac_sha384(secret, &a)?;
        }
    } else {
        let mut a = hmac_sha256(secret, &full_seed)?;
        while result.len() < out_len {
            let mut input = Vec::with_capacity(a.len() + full_seed.len());
            input.extend_from_slice(&a);
            input.extend_from_slice(&full_seed);
            result.extend_from_slice(&hmac_sha256(secret, &input)?);
            a = hmac_sha256(secret, &a)?;
        }
    }
    result.truncate(out_len);
    Some(result)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha384(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut mac = <HmacSha384 as Mac>::new_from_slice(key).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

/// Ordered TCP byte-stream reassembler for one direction of a connection.
struct TcpDirStream {
    next_seq: Option<u32>,
    ooo: BTreeMap<u32, Vec<u8>>,
    tls_buf: Vec<u8>,
    key_state: Option<TrafficKeyState>,
    seen_ccs: bool,
    /// Queued encrypted app-data records waiting for keylog arrival (race tolerance).
    pending_records: Vec<(u8, [u8; 2], Vec<u8>)>,
    /// True once first TLS 1.3 handshake encrypted record is skipped and app traffic begins.
    tls13_app_started: bool,
}

impl TcpDirStream {
    fn new() -> Self {
        Self {
            next_seq: None,
            ooo: BTreeMap::new(),
            tls_buf: Vec::new(),
            key_state: None,
            seen_ccs: false,
            pending_records: Vec::new(),
            tls13_app_started: false,
        }
    }

    fn feed(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let Some(mut expected) = self.next_seq else {
            self.next_seq = Some(seq.wrapping_add(payload.len() as u32));
            self.tls_buf.extend_from_slice(payload);
            return;
        };
        let diff = seq.wrapping_sub(expected) as i32;
        if diff == 0 {
            self.tls_buf.extend_from_slice(payload);
            expected = expected.wrapping_add(payload.len() as u32);
        } else if diff < 0 {
            // Retransmission / partial overlap
            let overlap = (-diff) as usize;
            if overlap < payload.len() {
                self.tls_buf.extend_from_slice(&payload[overlap..]);
                expected = expected.wrapping_add((payload.len() - overlap) as u32);
            }
        } else if diff < 256 * 1024 && self.ooo.len() < 64 {
            // Out-of-order segment
            self.ooo.entry(seq).or_insert_with(|| payload.to_vec());
            return;
        } else {
            // Huge gap (missed packet) — drop buffered data so we don't stall forever
            return;
        }

        // Drain contiguous OOO segments
        while let Some(seg) = self.ooo.remove(&expected) {
            expected = expected.wrapping_add(seg.len() as u32);
            self.tls_buf.extend_from_slice(&seg);
        }
        self.next_seq = Some(expected);

        // Cap buffer size
        if self.tls_buf.len() > 2 * 1024 * 1024 {
            self.tls_buf.clear();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowTuple {
    client_ip: IpAddr,
    client_port: u16,
    server_ip: IpAddr,
    server_port: u16,
}

struct TlsConn {
    tuple: FlowTuple,
    session_id: String,
    client_random: Option<[u8; 32]>,
    server_random: Option<[u8; 32]>,
    sni: String,
    suite: Option<CipherSuite>,
    c2s: TcpDirStream,
    s2c: TcpDirStream,
}

impl TlsConn {
    fn new(tuple: FlowTuple, idx: u64) -> Self {
        let sid = format!(
            "uprobe-tls-{}-{}:{}->{}:{}",
            idx, tuple.client_ip, tuple.client_port, tuple.server_ip, tuple.server_port
        );
        Self {
            tuple,
            session_id: sid,
            client_random: None,
            server_random: None,
            sni: String::new(),
            suite: None,
            c2s: TcpDirStream::new(),
            s2c: TcpDirStream::new(),
        }
    }

    fn process_records(
        &mut self,
        is_client: bool,
        keys: &KeyStore,
        tx: &mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) {
        let dir = if is_client { &mut self.c2s } else { &mut self.s2c };
        loop {
            if dir.tls_buf.len() < 5 {
                break;
            }
            let rtype = dir.tls_buf[0];
            let ver = [dir.tls_buf[1], dir.tls_buf[2]];
            let rlen = u16::from_be_bytes([dir.tls_buf[3], dir.tls_buf[4]]) as usize;
            // Basic sanity check on TLS record header
            if !matches!(rtype, 20..=23) || ver[0] != 3 || rlen > 18 * 1024 {
                // Not a TLS stream; clear buffer
                dir.tls_buf.clear();
                break;
            }
            if dir.tls_buf.len() < 5 + rlen {
                break;
            }
            let payload: Vec<u8> = dir.tls_buf[5..5 + rlen].to_vec();
            dir.tls_buf.drain(..5 + rlen);

            match rtype {
                22 => {
                    if dir.seen_ccs {
                        // In TLS 1.2, the record immediately after ChangeCipherSpec is the
                        // ENCRYPTED Handshake Finished (rtype=22, seq=0). It MUST be decrypted
                        // so `seq` advances from 0 -> 1 before Application Data (rtype=23)!
                        if dir.pending_records.len() < 256 {
                            dir.pending_records.push((rtype, ver, payload));
                        }
                    } else if is_client {
                        if let Some((cr, sni)) = parse_client_hello(&payload) {
                            self.client_random = Some(cr);
                            if !sni.is_empty() {
                                self.sni = sni;
                            }
                        }
                    } else if let Some((sr, suite)) = parse_server_hello(&payload) {
                        self.server_random = Some(sr);
                        self.suite = Some(suite);
                    }
                }
                20 => {
                    // ChangeCipherSpec
                    dir.seen_ccs = true;
                }
                21 => {
                    // Encrypted Alert after ChangeCipherSpec also consumes a TLS 1.2 sequence number
                    if dir.seen_ccs && dir.pending_records.len() < 256 {
                        dir.pending_records.push((rtype, ver, payload));
                    }
                }
                23 => {
                    // Application Data (in TLS 1.3 this also carries encrypted handshake records before app keys!)
                    if dir.pending_records.len() < 256 {
                        dir.pending_records.push((rtype, ver, payload));
                    }
                }
                _ => {}
            }
        }

        self.try_decrypt_pending(is_client, keys, tx);
    }

    fn try_decrypt_pending(
        &mut self,
        is_client: bool,
        keys: &KeyStore,
        tx: &mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) {
        let Some(cr) = self.client_random else {
            return;
        };
        let Some(suite) = self.suite else {
            return;
        };
        let Some(bundle) = keys.get(&cr) else {
            return;
        };

        let dir = if is_client { &mut self.c2s } else { &mut self.s2c };
        if dir.key_state.is_none() {
            if suite.is_tls13() {
                let sec = if is_client {
                    bundle.client_traffic_0.as_deref()
                } else {
                    bundle.server_traffic_0.as_deref()
                };
                if let Some(s) = sec {
                    dir.key_state = TrafficKeyState::from_tls13_secret(suite, s);
                }
            } else if let (Some(ref master), Some(sr)) = (bundle.master_secret, self.server_random) {
                dir.key_state =
                    TrafficKeyState::from_tls12_master(suite, master, &cr, &sr, is_client);
            }
        }

        let Some(ref mut ks) = dir.key_state else {
            return;
        };

        let records = std::mem::take(&mut dir.pending_records);
        for (rtype, ver, payload) in records {
            // In TLS 1.3, outer rtype=22 is never encrypted (all encrypted records use outer rtype=23)
            if suite.is_tls13() && rtype != 23 {
                continue;
            }
            if let Some((inner_type, plaintext)) = ks.decrypt_record(rtype, ver, &payload) {
                if suite.is_tls13() {
                    dir.tls13_app_started = true;
                }
                if inner_type == 23 && !plaintext.is_empty() {
                    // Match FlowCollector's convention: `src` is sender, `dst` is receiver
                    // (collector swaps `src`/`dst` on `SSL_read` so write & read share one connection!).
                    let (function, direction, ev_src_ip, ev_src_port, ev_dst_ip, ev_dst_port) =
                        if is_client {
                            (
                                "SSL_write".to_string(),
                                Some("write".to_string()),
                                self.tuple.client_ip.to_string(),
                                self.tuple.client_port,
                                self.tuple.server_ip.to_string(),
                                self.tuple.server_port,
                            )
                        } else {
                            (
                                "SSL_read".to_string(),
                                Some("read".to_string()),
                                self.tuple.server_ip.to_string(),
                                self.tuple.server_port,
                                self.tuple.client_ip.to_string(),
                                self.tuple.client_port,
                            )
                        };
                    let ss_family = if self.tuple.client_ip.is_ipv6() {
                        "AF_INET6".to_string()
                    } else {
                        "AF_INET".to_string()
                    };
                    let library = if !self.sni.is_empty() {
                        Some(format!("eBPF/BoringSSL-uprobe ({})", self.sni))
                    } else {
                        Some("eBPF/BoringSSL-uprobe".to_string())
                    };
                    let ev = DatalogEvent {
                        protocol: "tls".to_string(),
                        function,
                        src_addr: AddrField::Text(ev_src_ip),
                        dst_addr: AddrField::Text(ev_dst_ip),
                        src_port: ev_src_port,
                        dst_port: ev_dst_port,
                        ss_family,
                        ssl_session_id: self.session_id.clone(),
                        client_random: hex::encode(cr),
                        stream_id: None,
                        quic_scid: String::new(),
                        quic_dcid: String::new(),
                        http3_headers: None,
                        quic_stream_type: None,
                        direction,
                        quic_payload: None,
                        quic_midstream: None,
                        stream_offset: None,
                        fin: None,
                        library,
                        held_ms: None,
                        data: Bytes::from(plaintext),
                    };
                    let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                        AgentEvent::Datalog(ev),
                    )));
                }
            } else if suite.is_tls13() && !dir.tls13_app_started {
                // Before the first TLS 1.3 application record arrives, the encrypted handshake
                // records (EncryptedExtensions / Certificate / Finished) fail with app_traffic_0
                // key and seq stays at 0 — safely skip them until the first app record decrypts!
            }
        }
    }
}

/// Parses TLS ClientHello handshake payload -> `(client_random, sni)`.
fn parse_client_hello(payload: &[u8]) -> Option<([u8; 32], String)> {
    // Handshake type 1 = ClientHello, 3-byte length, 2-byte legacy_version, 32-byte random
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != 1 {
        return None;
    }
    let mut cr = [0u8; 32];
    cr.copy_from_slice(&payload[6..38]);

    let mut pos = 38;
    if pos >= payload.len() {
        return Some((cr, String::new()));
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return Some((cr, String::new()));
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > payload.len() {
        return Some((cr, String::new()));
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return Some((cr, String::new()));
    }
    let ext_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(payload.len());

    let mut sni = String::new();
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let elen = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0 && elen >= 5 {
            // server_name extension: 2-byte list len, 1-byte name_type (0), 2-byte host len
            let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            if 5 + name_len <= elen {
                if let Ok(host) = std::str::from_utf8(&payload[pos + 5..pos + 5 + name_len]) {
                    sni = host.to_string();
                }
            }
            break;
        }
        pos += elen;
    }
    Some((cr, sni))
}

/// Parses TLS ServerHello handshake payload -> `(server_random, CipherSuite)`.
fn parse_server_hello(payload: &[u8]) -> Option<([u8; 32], CipherSuite)> {
    // Handshake type 2 = ServerHello, 3-byte length, 2-byte legacy_version, 32-byte random
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != 2 {
        return None;
    }
    let mut sr = [0u8; 32];
    sr.copy_from_slice(&payload[6..38]);
    let sid_len = payload[38] as usize;
    let cs_pos = 39 + sid_len;
    if cs_pos + 2 > payload.len() {
        return None;
    }
    let cs_id = u16::from_be_bytes([payload[cs_pos], payload[cs_pos + 1]]);
    let suite = CipherSuite::from_u16(cs_id)?;
    Some((sr, suite))
}

/// Parses a kernel tracefs `trace_pipe` line produced by our `uprobe_events` definition:
/// `... label="CLIENT_TRAFFIC_SECRET_0" slen=32 cr={0x...,0x...,0x...,0x...} sec={0x...,0x...,0x...,0x...,0x...,0x...}`
pub(crate) fn parse_tracefs_keylog_line(line: &str) -> Option<(u32, String, [u8; 32], Vec<u8>)> {
    // Extract PID from standard trace_pipe prefix `<comm>-<pid>  [cpu] ...`
    let pid = line
        .split_whitespace()
        .next()
        .and_then(|tok| tok.rsplit('-').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let lbl_start = line.find("label=\"")? + 7;
    let lbl_end = lbl_start + line[lbl_start..].find('"')?;
    let label = line[lbl_start..lbl_end].to_string();
    if !matches!(
        label.as_str(),
        "CLIENT_RANDOM"
            | "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
            | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
            | "CLIENT_TRAFFIC_SECRET_0"
            | "SERVER_TRAFFIC_SECRET_0"
            | "EXPORTER_SECRET"
            | "EARLY_EXPORTER_SECRET"
            | "CLIENT_EARLY_TRAFFIC_SECRET"
    ) {
        return None;
    }

    let slen_start = line.find("slen=")? + 5;
    let slen_str = line[slen_start..].split_whitespace().next()?;
    let slen: usize = slen_str.parse().ok()?;
    if slen != 32 && slen != 48 {
        return None;
    }

    let cr_bytes = parse_u64_array_field(line, "cr={")?;
    if cr_bytes.len() < 32 {
        return None;
    }
    let mut cr = [0u8; 32];
    cr.copy_from_slice(&cr_bytes[..32]);

    let mut sec_bytes = parse_u64_array_field(line, "sec={")?;
    if sec_bytes.len() < slen {
        return None;
    }
    sec_bytes.truncate(slen);

    Some((pid, label, cr, sec_bytes))
}

fn parse_u64_array_field(line: &str, marker: &str) -> Option<Vec<u8>> {
    let start = line.find(marker)? + marker.len();
    let end = start + line[start..].find('}')?;
    let mut out = Vec::with_capacity(48);
    for tok in line[start..end].split(',') {
        let hex_str = tok.trim().strip_prefix("0x").unwrap_or(tok.trim());
        let val = u64::from_str_radix(hex_str, 16).ok()?;
        // Kernel fetched 64-bit words on little-endian AArch64; convert back to memory byte order.
        out.extend_from_slice(&val.to_le_bytes());
    }
    Some(out)
}

/// Active sidecar handle managing isolated tracefs uprobe events + live AF_PACKET TLS decryption.
pub struct UprobeTlsSidecar {
    stop_flag: Arc<AtomicBool>,
    trace_root: PathBuf,
    instance_dir: PathBuf,
    event_names: Vec<String>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl UprobeTlsSidecar {
    pub fn start(
        probes: Vec<BoringSslSecretProbe>,
        target_uid: u32,
        target_pkg: String,
        tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) -> Result<Self> {
        if probes.is_empty() {
            return Err(anyhow!("no BoringSSL probes to attach"));
        }
        let trace_root = if Path::new("/sys/kernel/tracing/uprobe_events").exists() {
            PathBuf::from("/sys/kernel/tracing")
        } else if Path::new("/sys/kernel/debug/tracing/uprobe_events").exists() {
            PathBuf::from("/sys/kernel/debug/tracing")
        } else {
            return Err(anyhow!("tracefs uprobe_events not found"));
        };

        // Use a neutral, non-identifying instance & group name and restrict permissions to 0700
        // so unprivileged apps enumerating `/sys/kernel/tracing/instances` cannot fingerprint friCap.
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_nanos() & 0xFFFF_FFFF) as u32)
            .unwrap_or(0x1a2b);
        let group = format!("tr_{stamp:08x}");
        let instance_dir = trace_root.join("instances").join(&group);
        fs::create_dir_all(&instance_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&instance_dir, fs::Permissions::from_mode(0o700));
        }

        let uprobe_events_path = trace_root.join("uprobe_events");
        let mut event_names = Vec::new();
        let mut attached_labels = Vec::new();

        for (idx, p) in probes.iter().enumerate() {
            let ev_name = format!("{group}/k{idx}");
            let real_spec = format!(
                "p:{ev_name} {}:0x{:x} label=+0(%x1):ustring slen=%x3:u64 cr=+{}({}(%x0)):x64[4] sec=+0(%x2):x64[6]\n",
                p.lib_path.display(),
                p.file_offset,
                p.client_random_offset,
                format_args!("+{}", p.s3_offset),
            );
            match OpenOptions::new().append(true).open(&uprobe_events_path) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(real_spec.as_bytes()) {
                        warn!(lib = %p.lib_name, error = %e, "failed to register uprobe event");
                        continue;
                    }
                    // Enable inside our isolated instance ONLY
                    let enable_path = instance_dir
                        .join("events")
                        .join(&group)
                        .join(format!("k{idx}"))
                        .join("enable");
                    if fs::write(&enable_path, b"1").is_ok() {
                        event_names.push(ev_name);
                        attached_labels.push(format!("{}@0x{:x}", p.lib_name, p.file_offset));
                        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                            AgentEvent::LibraryDetected {
                                protocol: "tls".into(),
                                library: format!("{} (uprobe)", p.lib_name),
                                message: format!(
                                    "BoringSSL ssl_log_secret @ 0x{:x} (s3=+0x{:x}, cr=+0x{:x})",
                                    p.file_offset, p.s3_offset, p.client_random_offset
                                ),
                                path: p.lib_path.to_string_lossy().into_owned(),
                            },
                        )));
                    } else {
                        let _ = remove_uprobe_event(&uprobe_events_path, &ev_name);
                    }
                }
                Err(e) => {
                    warn!(lib = %p.lib_name, error = %e, "failed to open uprobe_events");
                }
            }
        }

        if event_names.is_empty() {
            let _ = fs::remove_dir(&instance_dir);
            return Err(anyhow!("未能注册任何 BoringSSL uprobe 事件"));
        }

        let _ = fs::write(instance_dir.join("buffer_size_kb"), b"512");
        let _ = fs::write(instance_dir.join("tracing_on"), b"1");

        let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
            AgentEvent::Console {
                level: "info".into(),
                text: format!(
                    "已自动挂载无符号 BoringSSL 密钥 uprobe（小程序/Cronet/XWeb/Flutter 通用解密）：{}",
                    attached_labels.join(", ")
                ),
            },
        )));
        info!(libs = ?attached_labels, uid = target_uid, "uprobe BoringSSL TLS sidecar started");

        let stop_flag = Arc::new(AtomicBool::new(false));
        let keystore = Arc::new(RwLock::new(KeyStore::default()));
        let mut threads = Vec::new();

        // Thread 1: Read tracefs `trace_pipe` for real-time TLS secrets filtered by `target_uid`
        {
            let stop = Arc::clone(&stop_flag);
            let ks = Arc::clone(&keystore);
            let pipe_path = instance_dir.join("trace_pipe");
            let tx_k = tx.clone();
            let pkg = target_pkg.clone();
            if let Ok(h) = thread::Builder::new()
                .name("fricap-uprobe-keys".into())
                .spawn(move || {
                    run_trace_pipe_reader(pipe_path, target_uid, pkg, stop, ks, tx_k);
                })
            {
                threads.push(h);
            }
        }

        // Thread 2: Capture raw IPv4/IPv6 TCP packets via AF_PACKET and decrypt TLS 1.2 / 1.3 live
        #[cfg(target_os = "android")]
        {
            let stop = Arc::clone(&stop_flag);
            let ks = Arc::clone(&keystore);
            let tx_p = tx;
            if let Ok(h) = thread::Builder::new()
                .name("fricap-tls-decrypt".into())
                .spawn(move || {
                    run_af_packet_tls_decryptor(stop, ks, tx_p);
                })
            {
                threads.push(h);
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = tx;

        Ok(Self {
            stop_flag,
            trace_root,
            instance_dir,
            event_names,
            threads,
        })
    }

    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = fs::write(self.instance_dir.join("tracing_on"), b"0");
        for ev in &self.event_names {
            if let Some((grp, name)) = ev.split_once('/') {
                let en = self
                    .instance_dir
                    .join("events")
                    .join(grp)
                    .join(name)
                    .join("enable");
                let _ = fs::write(en, b"0");
            }
        }
        // 1. Join reader threads first so `trace_pipe` FD is closed.
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        // 2. Remove the isolated tracefs instance before deleting events (avoids EBUSY).
        let _ = fs::remove_dir(&self.instance_dir);
        // 3. Now detach uprobe events cleanly from `uprobe_events`.
        let uprobe_events_path = self.trace_root.join("uprobe_events");
        for ev in &self.event_names {
            if let Err(e) = remove_uprobe_event(&uprobe_events_path, ev) {
                warn!(event = %ev, error = %e, "failed to remove uprobe event");
            }
        }
        info!("uprobe BoringSSL TLS sidecar stopped cleanly");
    }
}

fn remove_uprobe_event(uprobe_events_path: &Path, ev_name: &str) -> Result<()> {
    let mut f = OpenOptions::new().append(true).open(uprobe_events_path)?;
    // tracefs requires the entire command in a single write() syscall (writeln! splits args & '\n').
    let cmd = format!("-:{ev_name}\n");
    f.write_all(cmd.as_bytes())?;
    Ok(())
}

fn read_pid_uid(pid: u32, cache: &mut HashMap<u32, u32>) -> Option<u32> {
    if let Some(&u) = cache.get(&pid) {
        return Some(u);
    }
    let st = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let uid = st
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())?;
    if cache.len() > 1024 {
        cache.clear();
    }
    cache.insert(pid, uid);
    Some(uid)
}

fn run_trace_pipe_reader(
    pipe_path: PathBuf,
    target_uid: u32,
    target_pkg: String,
    stop: Arc<AtomicBool>,
    keystore: Arc<RwLock<KeyStore>>,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
) {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe_path)
        {
            Ok(f) => f,
            Err(e) => {
                warn!(error = %e, "failed to open uprobe trace_pipe");
                return;
            }
        }
    };
    #[cfg(not(unix))]
    let file = match File::open(&pipe_path) {
        Ok(f) => f,
        Err(_) => return,
    };

    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut uid_cache: HashMap<u32, u32> = HashMap::new();
    let mut seen_pids = std::collections::BTreeSet::new();

    while !stop.load(Ordering::SeqCst) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                thread::sleep(Duration::from_millis(25));
            }
            Ok(_) => {
                if let Some((pid, label, cr, sec)) = parse_tracefs_keylog_line(&line) {
                    if pid > 0 {
                        if let Some(u) = read_pid_uid(pid, &mut uid_cache) {
                            if u != target_uid {
                                continue;
                            }
                        }
                        if seen_pids.insert(pid) {
                            let _ = tx.send(SessionRuntimeEvent::ProcessAttached {
                                pid,
                                name: target_pkg.clone(),
                            });
                        }
                    }
                    let keylog_line = format!("{label} {} {}", hex::encode(cr), hex::encode(&sec));
                    debug!(pid, label = %label, "uprobe captured BoringSSL TLS secret");
                    keystore.write().insert(&label, cr, sec);
                    let _ = tx.send(SessionRuntimeEvent::Agent(AgentEventWrapper(
                        AgentEvent::Keylog {
                            protocol: "tls".into(),
                            line: keylog_line,
                        },
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(40));
            }
        }
    }
}

#[cfg(target_os = "android")]
fn run_af_packet_tls_decryptor(
    stop: Arc<AtomicBool>,
    keystore: Arc<RwLock<KeyStore>>,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
) {
    // Open AF_PACKET SOCK_RAW on ETH_P_ALL (0x0003) with 200ms receive timeout so stop is instant.
    let eth_p_all: u16 = (libc::ETH_P_ALL as u16).to_be();
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            eth_p_all as libc::c_int,
        )
    };
    if fd < 0 {
        warn!("AF_PACKET raw socket open failed; uprobe will still export keys.log");
        return;
    }

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 150_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let rcvbuf: libc::c_int = 4 * 1024 * 1024;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut pkt = vec![0u8; 65536];
    let mut conns: HashMap<FlowTuple, TlsConn> = HashMap::new();
    let mut next_conn_idx: u64 = 1;
    let mut seen_key_version: u64 = 0;

    while !stop.load(Ordering::SeqCst) {
        // Flush any queued encrypted records as soon as new secrets arrive from tracefs uprobe
        {
            let ks_guard = keystore.read();
            if ks_guard.version != seen_key_version {
                seen_key_version = ks_guard.version;
                for conn in conns.values_mut() {
                    conn.try_decrypt_pending(true, &ks_guard, &tx);
                    conn.try_decrypt_pending(false, &ks_guard, &tx);
                }
            }
        }

        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut sll_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                pkt.as_mut_ptr() as *mut libc::c_void,
                pkt.len(),
                0,
                &mut sll as *mut _ as *mut libc::sockaddr,
                &mut sll_len,
            )
        };
        if n <= 0 {
            continue;
        }
        let frame = &pkt[..n as usize];
        // Ignore loopback duplicate packets if sll_pkttype == PACKET_OUTGOING on lo
        let Some((src_ip, src_port, dst_ip, dst_port, seq, tcp_flags, payload)) =
            parse_l2_l3_tcp(frame, sll.sll_hatype)
        else {
            continue;
        };

        // Determine connection orientation:
        // If we already know (src->dst) as client->server or (dst->src) as server->client, reuse it.
        let fwd = FlowTuple {
            client_ip: src_ip,
            client_port: src_port,
            server_ip: dst_ip,
            server_port: dst_port,
        };
        let rev = FlowTuple {
            client_ip: dst_ip,
            client_port: dst_port,
            server_ip: src_ip,
            server_port: src_port,
        };

        let (key_tuple, is_client) = if conns.contains_key(&fwd) {
            (fwd, true)
        } else if conns.contains_key(&rev) {
            (rev, false)
        } else {
            // Only start tracking connections that begin with a TLS ClientHello (0x16 0x03 ... 0x01)
            if payload.len() >= 6
                && payload[0] == 22
                && payload[1] == 3
                && payload[5] == 1
            {
                if conns.len() > 512 {
                    if let Some(old_k) = conns.keys().next().cloned() {
                        conns.remove(&old_k);
                    }
                }
                let idx = next_conn_idx;
                next_conn_idx += 1;
                conns.insert(fwd.clone(), TlsConn::new(fwd.clone(), idx));
                (fwd, true)
            } else {
                continue;
            }
        };

        if let Some(conn) = conns.get_mut(&key_tuple) {
            if !payload.is_empty() {
                if is_client {
                    conn.c2s.feed(seq, payload);
                } else {
                    conn.s2c.feed(seq, payload);
                }
                let ks_guard = keystore.read();
                conn.process_records(is_client, &ks_guard, &tx);
            }
            // Clean up connection on FIN/RST after flushing pending records
            if (tcp_flags & 0x05) != 0 {
                let ks_guard = keystore.read();
                conn.try_decrypt_pending(true, &ks_guard, &tx);
                conn.try_decrypt_pending(false, &ks_guard, &tx);
                if (tcp_flags & 0x04) != 0 {
                    conns.remove(&key_tuple);
                }
            }
        }
    }

    unsafe {
        libc::close(fd);
    }
}

/// Parses Ethernet (`ARPHRD_ETHER=1`) or Raw-IP (`rmnet_data*` / `tun0`, `ARPHRD_NONE=65534`
/// / `ARPHRD_RAWIP=519`) frames into `(src_ip, src_port, dst_ip, dst_port, seq, flags, tcp_payload)`.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn parse_l2_l3_tcp(frame: &[u8], hatype: u16) -> Option<(IpAddr, u16, IpAddr, u16, u32, u8, &[u8])> {
    let ip_slice = if hatype == 1 {
        // Ethernet header (14 bytes; handle optional 802.1Q VLAN tag)
        if frame.len() < 14 {
            return None;
        }
        let mut off = 14;
        let mut etype = u16::from_be_bytes([frame[12], frame[13]]);
        if etype == 0x8100 && frame.len() >= 18 {
            etype = u16::from_be_bytes([frame[16], frame[17]]);
            off = 18;
        }
        if etype != 0x0800 && etype != 0x86DD {
            return None;
        }
        &frame[off..]
    } else if !frame.is_empty() && matches!(frame[0] >> 4, 4 | 6) {
        // Raw IPv4 / IPv6 cellular (`rmnet_data*`) or VPN (`tun0`)
        frame
    } else if frame.len() >= 16 && matches!(frame[14] >> 4, 4 | 6) {
        &frame[14..]
    } else {
        return None;
    };

    if ip_slice.is_empty() {
        return None;
    }
    let (src_ip, dst_ip, tcp_slice) = match ip_slice[0] >> 4 {
        4 => {
            if ip_slice.len() < 20 {
                return None;
            }
            let ihl = ((ip_slice[0] & 0x0F) as usize) * 4;
            let total_len = u16::from_be_bytes([ip_slice[2], ip_slice[3]]) as usize;
            if ihl < 20 || ip_slice[9] != 6 || total_len < ihl || total_len > ip_slice.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                ip_slice[12],
                ip_slice[13],
                ip_slice[14],
                ip_slice[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                ip_slice[16],
                ip_slice[17],
                ip_slice[18],
                ip_slice[19],
            ));
            (src, dst, &ip_slice[ihl..total_len])
        }
        6 => {
            if ip_slice.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([ip_slice[4], ip_slice[5]]) as usize;
            if ip_slice[6] != 6 || 40 + payload_len > ip_slice.len() {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&ip_slice[8..24]);
            d.copy_from_slice(&ip_slice[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                &ip_slice[40..40 + payload_len],
            )
        }
        _ => return None,
    };

    if tcp_slice.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp_slice[0], tcp_slice[1]]);
    let dst_port = u16::from_be_bytes([tcp_slice[2], tcp_slice[3]]);
    let seq = u32::from_be_bytes([tcp_slice[4], tcp_slice[5], tcp_slice[6], tcp_slice[7]]);
    let data_off = ((tcp_slice[12] >> 4) as usize) * 4;
    let flags = tcp_slice[13];
    if data_off < 20 || data_off > tcp_slice.len() {
        return None;
    }
    Some((src_ip, src_port, dst_ip, dst_port, seq, flags, &tcp_slice[data_off..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tracefs_keylog_line_little_endian() {
        let line = "nt.mm:appbrand0-20650 [004] ..... 130100.123456: k0: (0x7a12345678) label=\"CLIENT_TRAFFIC_SECRET_0\" slen=32 cr={0x0807060504030201,0x100f0e0d0c0b0a09,0x1817161514131211,0x201f1e1d1c1b1a19} sec={0xa8a7a6a5a4a3a2a1,0xb0afaeadacabaaa9,0xb8b7b6b5b4b3b2b1,0xc0bfbebdbcbbbab9,0x0,0x0}";
        let (pid, label, cr, sec) = parse_tracefs_keylog_line(line).unwrap();
        assert_eq!(pid, 20650);
        assert_eq!(label, "CLIENT_TRAFFIC_SECRET_0");
        assert_eq!(cr[0], 0x01);
        assert_eq!(cr[7], 0x08);
        assert_eq!(cr[31], 0x20);
        assert_eq!(sec.len(), 32);
        assert_eq!(sec[0], 0xa1);
        assert_eq!(sec[31], 0xc0);
    }

    #[test]
    fn tls13_hkdf_and_aead_roundtrip() {
        let secret = [0x42u8; 32];
        let mut ks_enc =
            TrafficKeyState::from_tls13_secret(CipherSuite::Tls13Aes128GcmSha256, &secret).unwrap();
        let mut ks_dec =
            TrafficKeyState::from_tls13_secret(CipherSuite::Tls13Aes128GcmSha256, &secret).unwrap();

        let mut pt = b"GET /wxapp HTTP/1.1\r\nHost: api.weixin.qq.com\r\n\r\n".to_vec();
        pt.push(23); // inner content type = Application Data
        let payload_len = pt.len() + 16;
        let aad = [23u8, 3, 3, (payload_len >> 8) as u8, (payload_len & 0xFF) as u8];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&ks_enc.iv[..12]);
        let AeadCipher::Aes128(ref c) = ks_enc.cipher else {
            unreachable!()
        };
        let tag = c.encrypt_in_place_detached((&nonce).into(), &aad, &mut pt).unwrap();
        pt.extend_from_slice(&tag);
        ks_enc.seq += 1;

        let (inner, decrypted) = ks_dec.decrypt_record(23, [3, 3], &pt).unwrap();
        assert_eq!(inner, 23);
        assert_eq!(
            decrypted,
            b"GET /wxapp HTTP/1.1\r\nHost: api.weixin.qq.com\r\n\r\n"
        );
    }

    #[test]
    fn tls12_ccs_finished_seq0_then_appdata_seq1_roundtrip() {
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];
        let master = [0x33u8; 48];
        let suite = CipherSuite::Tls12Aes128GcmSha256;

        let mut enc = TrafficKeyState::from_tls12_master(suite, &master, &cr, &sr, true).unwrap();
        let make_tls12_record = |ks: &mut TrafficKeyState, rtype: u8, pt: &[u8]| -> Vec<u8> {
            let explicit_nonce = ks.seq.to_be_bytes();
            let mut nonce = [0u8; 12];
            nonce[0..4].copy_from_slice(&ks.iv[..4]);
            nonce[4..12].copy_from_slice(&explicit_nonce);
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&explicit_nonce);
            aad[8] = rtype;
            aad[9] = 3;
            aad[10] = 3;
            aad[11] = (pt.len() >> 8) as u8;
            aad[12] = (pt.len() & 0xFF) as u8;
            let mut buf = pt.to_vec();
            let AeadCipher::Aes128(ref c) = ks.cipher else {
                unreachable!()
            };
            let tag = c.encrypt_in_place_detached((&nonce).into(), &aad, &mut buf).unwrap();
            ks.seq += 1;
            let mut payload = Vec::new();
            payload.extend_from_slice(&explicit_nonce);
            payload.extend_from_slice(&buf);
            payload.extend_from_slice(&tag);
            let mut rec = vec![rtype, 3, 3, (payload.len() >> 8) as u8, (payload.len() & 0xFF) as u8];
            rec.extend_from_slice(&payload);
            rec
        };

        // Build full client flight: ChangeCipherSpec(20) + Encrypted Finished(22, seq=0) + AppData(23, seq=1)
        let mut wire = vec![20u8, 3, 3, 0, 1, 1];
        wire.extend_from_slice(&make_tls12_record(&mut enc, 22, &[20, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
        let http_req = b"POST /api/login HTTP/1.1\r\nHost: api.nfsq.com.cn\r\n\r\n{\"wxcode\":\"0a1b2c3d\"}";
        wire.extend_from_slice(&make_tls12_record(&mut enc, 23, http_req));

        let tuple = FlowTuple {
            client_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 7, 70)),
            client_port: 52220,
            server_ip: IpAddr::V4(Ipv4Addr::new(47, 111, 171, 3)),
            server_port: 443,
        };
        let mut conn = TlsConn::new(tuple, 1);
        conn.client_random = Some(cr);
        conn.server_random = Some(sr);
        conn.suite = Some(suite);
        conn.sni = "api.nfsq.com.cn".into();

        let mut ks = KeyStore::default();
        ks.insert("CLIENT_RANDOM", cr, master.to_vec());

        let (tx, mut rx) = mpsc::unbounded_channel();
        conn.c2s.feed(1000, &wire);
        conn.process_records(true, &ks, &tx);

        let ev = rx.try_recv().expect("expected decrypted TLS 1.2 AppData event");
        match ev {
            SessionRuntimeEvent::Agent(AgentEventWrapper(AgentEvent::Datalog(dl))) => {
                assert_eq!(dl.data.as_ref(), http_req);
            }
            _ => panic!("unexpected event variant"),
        }
    }
}
