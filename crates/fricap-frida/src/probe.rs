use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::config::CapturePreset;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LibraryHint {
    pub name: String,
    pub category: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub package: String,
    pub running_pids: Vec<u32>,
    pub libraries: Vec<LibraryHint>,
    pub has_flutter: bool,
    pub has_cronet: bool,
    pub has_webview: bool,
    pub has_conscrypt: bool,
    pub has_pairip: bool,
    pub has_signal: bool,
    pub has_go_or_rust_tls: bool,
    pub recommended_preset: CapturePreset,
    pub reasons: Vec<String>,
}

const KNOWN_LIBS: &[(&str, &str, &str)] = &[
    ("libflutter.so", "flutter", "Flutter / Dart BoringSSL (static)"),
    ("libapp.so", "flutter", "Flutter AOT snapshot"),
    ("libcronet", "cronet", "Cronet QUIC/HTTP3 stack"),
    ("libhttpengine", "cronet", "Android HttpEngine / Cronet"),
    ("libmonochrome", "webview", "Chromium / WebView TLS stack"),
    ("libwebviewchromium", "webview", "WebView Chromium TLS stack"),
    ("libconscrypt", "conscrypt", "Android Conscrypt BoringSSL"),
    ("libjavacrypto", "conscrypt", "Android JavaCrypto BoringSSL"),
    ("libssl.so", "openssl", "OpenSSL / BoringSSL shared library"),
    ("libpairipcore", "anti_tamper", "PairIP integrity protection detected"),
    ("libsignal_jni", "signal", "Signal native library"),
    ("libtgnet", "mtproto", "Telegram MTProto network stack"),
    ("libwolfssl", "wolfssl", "wolfSSL library"),
    ("libgnutls", "gnutls", "GnuTLS library"),
    ("libmbedtls", "mbedtls", "mbedTLS library"),
    ("libnss3", "nss", "Mozilla NSS library"),
    ("libgojni", "gotls", "Go Mobile TLS runtime"),
];

/// Classifies discovered shared library filenames into a structured `ProbeReport`.
pub fn classify_libraries(package: &str, running_pids: Vec<u32>, lib_names: &[String]) -> ProbeReport {
    let mut seen = BTreeSet::new();
    let mut hints = Vec::new();
    let mut has_flutter = false;
    let mut has_cronet = false;
    let mut has_webview = false;
    let mut has_conscrypt = false;
    let mut has_pairip = false;
    let mut has_signal = false;
    let mut has_go_or_rust_tls = false;

    for raw in lib_names {
        let base = raw.rsplit('/').next().unwrap_or(raw).to_ascii_lowercase();
        if !base.ends_with(".so") && !base.contains(".so.") {
            continue;
        }
        for (needle, cat, note) in KNOWN_LIBS {
            if base.contains(needle) && seen.insert(base.clone()) {
                match *cat {
                    "flutter" => has_flutter = true,
                    "cronet" => has_cronet = true,
                    "webview" => has_webview = true,
                    "conscrypt" => has_conscrypt = true,
                    "anti_tamper" => has_pairip = true,
                    "signal" => has_signal = true,
                    "gotls" => has_go_or_rust_tls = true,
                    _ => {}
                }
                hints.push(LibraryHint {
                    name: base.clone(),
                    category: (*cat).to_string(),
                    note: (*note).to_string(),
                });
                break;
            }
        }
    }

    let mut reasons = Vec::new();
    let recommended_preset = if has_pairip {
        reasons.push("检测到 PairIP 完整性保护特征，推荐使用防崩溃 PairIP-Safe 预设".to_string());
        CapturePreset::PairipSafe
    } else if has_flutter || has_cronet {
        if has_flutter {
            reasons.push("检测到 Flutter 运行时，推荐开启 Pattern 增强预设".to_string());
        }
        if has_cronet {
            reasons.push("检测到 Cronet / HttpEngine，推荐开启 QUIC/HTTP3 捕获预设".to_string());
        }
        CapturePreset::FlutterCronetQuic
    } else {
        reasons.push("使用标准 TLS 明文 + Keylog + SDK 归因预设即可完整覆盖".to_string());
        CapturePreset::Standard
    };

    if has_webview {
        reasons.push("应用包含 WebView Chromium 网络栈，已支持 Java 层 URL 上下文关联".to_string());
    }
    if has_conscrypt {
        reasons.push("检测到 Conscrypt 系统 TLS 库".to_string());
    }
    if has_signal {
        reasons.push("检测到 Signal 原生库，可在高级设置选择 signal/all 协议".to_string());
    }

    ProbeReport {
        package: package.to_string(),
        running_pids,
        libraries: hints,
        has_flutter,
        has_cronet,
        has_webview,
        has_conscrypt,
        has_pairip,
        has_signal,
        has_go_or_rust_tls,
        recommended_preset,
        reasons,
    }
}

/// Scans `/proc/<pid>/maps` on Linux/Android for mapped `.so` libraries.
pub fn probe_pid_maps(pid: u32) -> Vec<String> {
    let path = format!("/proc/{pid}/maps");
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut set = BTreeSet::new();
    for line in content.lines() {
        if let Some(pos) = line.rfind('/') {
            let candidate = line[pos + 1..].trim();
            if candidate.contains(".so") {
                set.insert(candidate.to_string());
            }
        }
    }
    set.into_iter().collect()
}

/// Lightweight pure-Rust ZIP central-directory parser that uses `Seek` to read only
/// the EOCD tail (<= 65 KiB) and the Central Directory from disk — avoiding loading
/// large 100+ MiB APKs into RAM.
pub fn probe_apk_file(path: &Path) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(file_len) = file.seek(SeekFrom::End(0)) else {
        return Vec::new();
    };
    if file_len < 22 {
        return Vec::new();
    }

    let tail_len = file_len.min(65557) as usize;
    let tail_start = file_len - tail_len as u64;
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return Vec::new();
    }
    let mut tail = vec![0u8; tail_len];
    if file.read_exact(&mut tail).is_err() {
        return Vec::new();
    }

    let eocd_sig = [0x50, 0x4b, 0x05, 0x06];
    let mut eocd_pos = None;
    for i in (0..=tail.len() - 22).rev() {
        if tail[i..i + 4] == eocd_sig {
            eocd_pos = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd_pos else {
        return Vec::new();
    };
    let total_entries = u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        tail[eocd + 12],
        tail[eocd + 13],
        tail[eocd + 14],
        tail[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        tail[eocd + 16],
        tail[eocd + 17],
        tail[eocd + 18],
        tail[eocd + 19],
    ]) as u64;

    // Cap Central Directory read to 16 MiB to protect against malformed APKs
    if cd_size == 0 || cd_size > 16 * 1024 * 1024 || cd_offset + cd_size as u64 > file_len {
        return Vec::new();
    }
    if file.seek(SeekFrom::Start(cd_offset)).is_err() {
        return Vec::new();
    }
    let mut cd_buf = vec![0u8; cd_size];
    if file.read_exact(&mut cd_buf).is_err() {
        return Vec::new();
    }
    parse_central_directory_entries(&cd_buf, total_entries)
}

fn parse_central_directory_entries(cd: &[u8], total_entries: usize) -> Vec<String> {
    let cd_sig = [0x50, 0x4b, 0x01, 0x02];
    let mut pos = 0usize;
    let mut out = BTreeSet::new();

    for _ in 0..total_entries {
        if pos + 46 > cd.len() || cd[pos..pos + 4] != cd_sig {
            break;
        }
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let name_start = pos + 46;
        let name_end = name_start.saturating_add(name_len);
        if name_end > cd.len() {
            break;
        }
        if let Ok(name) = std::str::from_utf8(&cd[name_start..name_end]) {
            if name.starts_with("lib/") && name.ends_with(".so") {
                out.insert(name.to_string());
            }
        }
        pos = name_end + extra_len + comment_len;
    }

    out.into_iter().collect()
}

/// Lightweight pure-Rust ZIP central-directory parser for in-memory bytes.
pub fn probe_apk_bytes(bytes: &[u8]) -> Vec<String> {
    let eocd_sig = [0x50, 0x4b, 0x05, 0x06];
    if bytes.len() < 22 {
        return Vec::new();
    }
    let search_start = bytes.len().saturating_sub(65557);
    let mut eocd_pos = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if bytes[i..i + 4] == eocd_sig {
            eocd_pos = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd_pos else {
        return Vec::new();
    };
    let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if cd_offset >= bytes.len() {
        return Vec::new();
    }
    parse_central_directory_entries(&bytes[cd_offset..], total_entries)
}

/// Probes an installed Android package by inspecting `/proc/<pid>/maps` (if running)
/// and any APK paths discovered under `/data/app` or via `apk_paths`.
pub fn probe_package_installed(package: &str, running_pids: Vec<u32>, apk_paths: &[String]) -> ProbeReport {
    let mut libs = BTreeSet::new();
    for pid in &running_pids {
        for lib in probe_pid_maps(*pid) {
            libs.insert(lib);
        }
    }
    for path in apk_paths {
        for lib in probe_apk_file(Path::new(path)) {
            libs.insert(lib);
        }
    }
    let lib_vec: Vec<String> = libs.into_iter().collect();
    classify_libraries(package, running_pids, &lib_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_flutter_and_pairip_presets() {
        let flutter = classify_libraries(
            "com.example.flutter",
            vec![1234],
            &["/data/app/lib/arm64/libflutter.so".into(), "libapp.so".into()],
        );
        assert!(flutter.has_flutter);
        assert_eq!(flutter.recommended_preset, CapturePreset::FlutterCronetQuic);

        let pairip = classify_libraries(
            "com.example.guarded",
            vec![],
            &["libpairipcore.so".into(), "libssl.so".into()],
        );
        assert!(pairip.has_pairip);
        assert_eq!(pairip.recommended_preset, CapturePreset::PairipSafe);
    }

    #[test]
    fn parses_minimal_zip_central_directory() {
        let fname = b"lib/arm64-v8a/libcronet.120.so";
        let mut zip = Vec::new();
        // Central directory header directly at offset 0 (no local entry needed for EOCD test)
        zip.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        zip.extend_from_slice(&[0u8; 24]); // fields up to name_len
        zip.extend_from_slice(&(fname.len() as u16).to_le_bytes()); // name_len
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra_len
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment_len
        zip.extend_from_slice(&[0u8; 12]); // disk/attr/offset
        zip.extend_from_slice(fname);
        let cd_size = zip.len() as u32;
        // EOCD
        zip.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk
        zip.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // cd offset
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

        let libs = probe_apk_bytes(&zip);
        assert_eq!(libs, vec!["lib/arm64-v8a/libcronet.120.so"]);
    }
}
