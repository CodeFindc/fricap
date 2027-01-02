//! Universal AArch64 ELF scanner that locates BoringSSL's stripped `ssl_log_secret`
//! function and its exact `SSL->s3->client_random` offsets (`s3_off`, `cr_off`) inside
//! bundled mobile TLS libraries such as WeChat's `libcronet*.so`, `libxwebcore.so`,
//! and Flutter's `libflutter.so` — without requiring any exported symbols.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::Result;
use tracing::debug;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoringSslSecretProbe {
    pub lib_path: PathBuf,
    pub lib_name: String,
    /// File offset of `ssl_log_secret(const SSL *ssl, const char *label, Span<const uint8_t> secret)`.
    pub file_offset: u64,
    /// Offset of `s3` pointer inside `SSL` (typically `0x30`).
    pub s3_offset: u32,
    /// Offset of `client_random[32]` inside `SSL3_STATE` (typically `0x30`).
    pub client_random_offset: u32,
    /// Number of keylog label XREFs that voted for this target function.
    pub votes: usize,
}

#[derive(Debug, Clone, Copy)]
struct LoadSeg {
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

const KEYLOG_LABELS: &[&[u8]] = &[
    b"CLIENT_HANDSHAKE_TRAFFIC_SECRET\0",
    b"SERVER_HANDSHAKE_TRAFFIC_SECRET\0",
    b"CLIENT_TRAFFIC_SECRET_0\0",
    b"SERVER_TRAFFIC_SECRET_0\0",
    b"CLIENT_RANDOM\0",
];

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn vaddr_to_foff(segs: &[LoadSeg], va: u64) -> Option<u64> {
    for s in segs {
        if va >= s.p_vaddr && va < s.p_vaddr + s.p_filesz {
            return Some(s.p_offset + (va - s.p_vaddr));
        }
    }
    None
}

fn foff_to_vaddr(segs: &[LoadSeg], foff: u64) -> Option<u64> {
    for s in segs {
        if foff >= s.p_offset && foff < s.p_offset + s.p_filesz {
            return Some(s.p_vaddr + (foff - s.p_offset));
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scans an AArch64 ELF shared library (streamed in bounded section reads so even a 180 MB
/// `libxwebcore.so` uses modest RAM) for BoringSSL's `ssl_log_secret` function.
pub fn scan_aarch64_boringssl_log_secret(path: &Path) -> Result<Option<BoringSslSecretProbe>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 64 {
        return Ok(None);
    }

    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)?;
    // ELF64 little-endian AArch64 (e_machine = 183)
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 || read_u16_le(&ehdr, 18) != 183 {
        return Ok(None);
    }

    let e_phoff = read_u64_le(&ehdr, 32);
    let e_shoff = read_u64_le(&ehdr, 40);
    let e_phentsize = read_u16_le(&ehdr, 54) as usize;
    let e_phnum = read_u16_le(&ehdr, 56) as usize;
    let e_shentsize = read_u16_le(&ehdr, 58) as usize;
    let e_shnum = read_u16_le(&ehdr, 60) as usize;
    let e_shstrndx = read_u16_le(&ehdr, 62) as usize;

    if e_phnum == 0 || e_phentsize < 56 || e_shnum == 0 || e_shentsize < 64 || e_shstrndx >= e_shnum {
        return Ok(None);
    }

    // Read program headers
    let mut ph_buf = vec![0u8; e_phnum * e_phentsize];
    file.seek(SeekFrom::Start(e_phoff))?;
    file.read_exact(&mut ph_buf)?;
    let mut segs = Vec::new();
    for i in 0..e_phnum {
        let o = i * e_phentsize;
        let p_type = read_u32_le(&ph_buf, o);
        if p_type == 1 {
            // PT_LOAD
            segs.push(LoadSeg {
                p_offset: read_u64_le(&ph_buf, o + 8),
                p_vaddr: read_u64_le(&ph_buf, o + 16),
                p_filesz: read_u64_le(&ph_buf, o + 32),
            });
        }
    }

    // Read section headers
    let mut sh_buf = vec![0u8; e_shnum * e_shentsize];
    file.seek(SeekFrom::Start(e_shoff))?;
    file.read_exact(&mut sh_buf)?;

    let shstr_hdr_off = e_shstrndx * e_shentsize;
    let shstr_off = read_u64_le(&sh_buf, shstr_hdr_off + 24);
    let shstr_sz = read_u64_le(&sh_buf, shstr_hdr_off + 32).min(4 * 1024 * 1024) as usize;
    let mut shstr = vec![0u8; shstr_sz];
    file.seek(SeekFrom::Start(shstr_off))?;
    file.read_exact(&mut shstr)?;

    let mut text_sec: Option<(u64, u64, u64)> = None; // (foff, vaddr, size)
    let mut rodata_secs: Vec<(u64, u64, u64)> = Vec::new();

    for i in 0..e_shnum {
        let o = i * e_shentsize;
        let sh_name = read_u32_le(&sh_buf, o) as usize;
        let sh_flags = read_u64_le(&sh_buf, o + 8);
        let sh_addr = read_u64_le(&sh_buf, o + 16);
        let sh_offset = read_u64_le(&sh_buf, o + 24);
        let sh_size = read_u64_le(&sh_buf, o + 32);
        if sh_name >= shstr.len() || sh_size == 0 || sh_offset + sh_size > file_len {
            continue;
        }
        let end = shstr[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| sh_name + p)
            .unwrap_or(shstr.len());
        let name = std::str::from_utf8(&shstr[sh_name..end]).unwrap_or("");
        if name == ".text" {
            text_sec = Some((sh_offset, sh_addr, sh_size));
        } else if name == ".rodata" || (sh_flags & 0x2 != 0 && sh_flags & 0x4 == 0 && name.starts_with(".rodata")) {
            rodata_secs.push((sh_offset, sh_addr, sh_size));
        }
    }

    let Some((text_foff, text_vaddr, text_size)) = text_sec else {
        return Ok(None);
    };
    if text_size < 16 || text_size > 256 * 1024 * 1024 {
        return Ok(None);
    }

    // 1. Locate BoringSSL keylog label VAs inside `.rodata` (fast chunked scan)
    let mut label_vas: Vec<u64> = Vec::new();
    for (ro_foff, _ro_va, ro_size) in &rodata_secs {
        if *ro_size > 64 * 1024 * 1024 {
            continue;
        }
        let mut ro_buf = vec![0u8; *ro_size as usize];
        file.seek(SeekFrom::Start(*ro_foff))?;
        file.read_exact(&mut ro_buf)?;
        for lbl in KEYLOG_LABELS {
            if let Some(pos) = find_subslice(&ro_buf, lbl) {
                if let Some(va) = foff_to_vaddr(&segs, *ro_foff + pos as u64) {
                    if !label_vas.contains(&va) {
                        label_vas.push(va);
                    }
                }
            }
        }
    }
    if label_vas.len() < 2 {
        return Ok(None);
    }

    let target_pages: Vec<u64> = {
        let mut p: Vec<u64> = label_vas.iter().map(|va| va & !0xFFF).collect();
        p.sort_unstable();
        p.dedup();
        p
    };

    // 2. Scan `.text` in 2 MiB windows for AArch64 `ADRP + ADD` XREFs to the label VAs,
    //    followed by a nearby `BL <callee>` (or outlined `B <real_callee>` thunk).
    let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
    const CHUNK_INSNS: usize = 512 * 1024; // 2 MiB per chunk
    const OVERLAP_INSNS: usize = 16;
    let total_insns = (text_size / 4) as usize;
    let mut pos_insn = 0usize;
    let mut chunk_buf = Vec::new();

    while pos_insn < total_insns {
        let count = (total_insns - pos_insn).min(CHUNK_INSNS);
        let read_insns = (total_insns - pos_insn).min(count + OVERLAP_INSNS);
        chunk_buf.resize(read_insns * 4, 0);
        file.seek(SeekFrom::Start(text_foff + (pos_insn as u64) * 4))?;
        file.read_exact(&mut chunk_buf)?;

        for i in 0..count {
            let insn = read_u32_le(&chunk_buf, i * 4);
            // ADRP Xd, #page: bits[31]=1, bits[28:24]=10000 => mask 0x9F00_0000 == 0x9000_0000
            if (insn & 0x9F00_0000) != 0x9000_0000 {
                continue;
            }
            let pc = text_vaddr + ((pos_insn + i) as u64) * 4;
            let immlo = ((insn >> 29) & 0x3) as i64;
            let immhi = ((insn >> 5) & 0x7_FFFF) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            let page = ((pc & !0xFFF) as i64).wrapping_add(imm << 12) as u64;
            if target_pages.binary_search(&page).is_err() {
                continue;
            }

            let rd = insn & 0x1F;
            for k in 1..=5 {
                if i + k >= read_insns {
                    break;
                }
                let ni = read_u32_le(&chunk_buf, (i + k) * 4);
                // ADD Xd, Xn, #imm12: (ni & 0xFFC0_0000) == 0x9100_0000
                if (ni & 0xFFC0_0000) == 0x9100_0000 && ((ni >> 5) & 0x1F) == rd {
                    let target = page.wrapping_add(((ni >> 10) & 0xFFF) as u64);
                    if label_vas.contains(&target) {
                        for m in (k + 1)..=(k + 10) {
                            if i + m >= read_insns {
                                break;
                            }
                            let bi = read_u32_le(&chunk_buf, (i + m) * 4);
                            // BL #imm26: (bi & 0xFC00_0000) == 0x9400_0000
                            if (bi & 0xFC00_0000) == 0x9400_0000 {
                                let mut simm = (bi & 0x03FF_FFFF) as i64;
                                if (simm & (1 << 25)) != 0 {
                                    simm -= 1 << 26;
                                }
                                let bl_pc = pc + (m as u64) * 4;
                                let callee = (bl_pc as i64).wrapping_add(simm << 2) as u64;
                                *votes.entry(callee).or_insert(0) += 1;
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        pos_insn += count;
    }

    let (&best_va, &best_votes) = match votes.iter().max_by_key(|&(_, v)| *v) {
        Some(pair) if *pair.1 >= 2 => pair,
        _ => return Ok(None),
    };

    // 3. Follow Clang `-moutline` tail-branch thunk if present (e.g., `mov x0, x19; mov x2, x21; b <real_fn>`)
    let mut final_va = best_va;
    if let Some(foff) = vaddr_to_foff(&segs, best_va) {
        let mut head = [0u8; 24];
        if foff + 24 <= file_len {
            file.seek(SeekFrom::Start(foff))?;
            if file.read_exact(&mut head).is_ok() {
                for j in 0..5 {
                    let w = read_u32_le(&head, j * 4);
                    // Unconditional branch B #imm26: (w & 0xFC00_0000) == 0x1400_0000
                    if (w & 0xFC00_0000) == 0x1400_0000 {
                        let mut simm = (w & 0x03FF_FFFF) as i64;
                        if (simm & (1 << 25)) != 0 {
                            simm -= 1 << 26;
                        }
                        final_va = ((best_va + (j as u64) * 4) as i64).wrapping_add(simm << 2) as u64;
                        debug!(
                            path = %path.display(),
                            thunk = format_args!("0x{best_va:x}"),
                            real = format_args!("0x{final_va:x}"),
                            "followed outlined ssl_log_secret thunk"
                        );
                        break;
                    }
                }
            }
        }
    }

    let Some(final_foff) = vaddr_to_foff(&segs, final_va) else {
        return Ok(None);
    };

    // 4. Decode exact `(s3_offset, client_random_offset)` directly from `ssl_log_secret` body
    //    around `mov w2, #0x20` (`0x5280_0402`), falling back to BoringSSL standard `(0x30, 0x30)`.
    let (s3_offset, client_random_offset) =
        decode_client_random_offsets(&mut file, final_foff, file_len).unwrap_or((0x30, 0x30));

    let lib_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("libboringssl.so")
        .to_string();

    Ok(Some(BoringSslSecretProbe {
        lib_path: path.to_path_buf(),
        lib_name,
        file_offset: final_foff,
        s3_offset,
        client_random_offset,
        votes: best_votes,
    }))
}

fn decode_client_random_offsets(
    file: &mut File,
    fn_foff: u64,
    file_len: u64,
) -> Option<(u32, u32)> {
    let scan_len = (file_len.saturating_sub(fn_foff)).min(0x1C0) as usize;
    if scan_len < 32 {
        return None;
    }
    let mut body = vec![0u8; scan_len];
    file.seek(SeekFrom::Start(fn_foff)).ok()?;
    file.read_exact(&mut body).ok()?;

    let insns = scan_len / 4;
    for i in 0..insns {
        let w = read_u32_le(&body, i * 4);
        // `mov w2, #0x20` (32-byte client_random length)
        if w == 0x5280_0402 {
            let mut s3_off: Option<u32> = None;
            let mut cr_off: Option<u32> = None;
            let lo = i.saturating_sub(4);
            let hi = (i + 5).min(insns);
            for j in lo..hi {
                let ins = read_u32_le(&body, j * 4);
                // LDR Xd, [Xn, #imm12*8] where Xn != SP (31)
                if (ins & 0xFFC0_0000) == 0xF940_0000 && ((ins >> 5) & 0x1F) != 31 {
                    let off = ((ins >> 10) & 0xFFF) * 8;
                    if (0x10..=0x200).contains(&off) {
                        s3_off = Some(off);
                    }
                }
                // ADD X1, Xn, #imm12 where Xn != SP (31)
                if (ins & 0xFFC0_0000) == 0x9100_0000
                    && (ins & 0x1F) == 1
                    && ((ins >> 5) & 0x1F) != 31
                {
                    let off = (ins >> 10) & 0xFFF;
                    if off <= 0x200 {
                        cr_off = Some(off);
                    }
                }
            }
            if let (Some(s3), Some(cr)) = (s3_off, cr_off) {
                return Some((s3, cr));
            }
        }
    }
    None
}

fn extract_openssl_version_from_bytes(buf: &[u8]) -> Option<String> {
    let marker = b"OpenSSL ";
    let mut idx = 0usize;
    while idx + marker.len() + 5 < buf.len() {
        let Some(rel) = find_subslice(&buf[idx..], marker) else {
            break;
        };
        let pos = idx + rel + marker.len();
        let tail = &buf[pos..(pos + 16).min(buf.len())];
        let ver_len = tail
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'.')
            .count();
        if ver_len >= 5 && tail[0].is_ascii_digit() && tail[1] == b'.' {
            let ver = std::str::from_utf8(&tail[..ver_len]).ok()?;
            return Some(format!("openssl {}", ver.to_ascii_lowercase()));
        }
        idx = pos;
    }
    None
}

/// Inspects an ELF file quickly to verify whether it **defines** (not merely imports `UND`)
/// `SSL_read`, `SSL_write`, and `SSL_set_fd` in `.dynsym`, and extracts its OpenSSL version
/// string (checking sibling `libcrypto*.so` as well, e.g. WeChat's `OpenSSL 1.1.1l`).
/// Returns `Some(version)` when eCapture can hook it via symbols (empty string for BoringSSL/auto).
pub fn detect_exported_openssl_version(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len < 64 || len > 32 * 1024 * 1024 {
        return None;
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.read_to_end(&mut buf).ok()?;
    // Verify ELF64 LE AArch64 and check `.dynsym` for DEFINED (`st_shndx != 0`) SSL_read + SSL_write + SSL_set_fd
    if !elf64_defines_dynsyms(&buf, &["SSL_read", "SSL_write", "SSL_set_fd"]) {
        return None;
    }
    if let Some(v) = extract_openssl_version_from_bytes(&buf) {
        return Some(v);
    }
    // Check sibling `libcrypto*.so` (OpenSSL stores the version banner inside libcrypto)
    if let Some(dir) = path.parent() {
        for cand in [
            "libcrypto.so",
            "libcrypto.so.3",
            "libcrypto.so.1.1",
            "libttcrypto.so",
        ] {
            let cp = dir.join(cand);
            if let Ok(mut cf) = File::open(&cp) {
                if let Ok(meta) = cf.metadata() {
                    if meta.len() <= 32 * 1024 * 1024 {
                        let mut cbuf = Vec::with_capacity(meta.len() as usize);
                        if cf.read_to_end(&mut cbuf).is_ok() {
                            if let Some(v) = extract_openssl_version_from_bytes(&cbuf) {
                                return Some(v);
                            }
                        }
                    }
                }
            }
        }
    }
    Some(String::new())
}

/// Checks whether an ELF64 LE binary **defines** (i.e. `st_shndx != 0`, not `UND`) all required
/// symbol names in its `.dynsym` section. Prevents false positives on wrapper libraries like
/// `libsscronet.so` that only import `SSL_*` from `libttboringssl.so`.
fn elf64_defines_dynsyms(buf: &[u8], required: &[&str]) -> bool {
    if buf.len() < 64 || &buf[0..4] != b"\x7fELF" || buf[4] != 2 || buf[5] != 1 {
        return false;
    }
    let e_shoff = read_u64_le(buf, 40) as usize;
    let e_shentsize = read_u16_le(buf, 58) as usize;
    let e_shnum = read_u16_le(buf, 60) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shoff + e_shentsize * e_shnum > buf.len()
    {
        return false;
    }
    // Find SHT_DYNSYM (sh_type == 11) and its linked string table (sh_link)
    for i in 0..e_shnum {
        let o = e_shoff + i * e_shentsize;
        let sh_type = read_u32_le(buf, o + 4);
        if sh_type != 11 {
            continue;
        }
        let sym_off = read_u64_le(buf, o + 24) as usize;
        let sym_size = read_u64_le(buf, o + 32) as usize;
        let str_idx = read_u32_le(buf, o + 40) as usize;
        let sym_entsize = (read_u64_le(buf, o + 56) as usize).max(24);
        if str_idx >= e_shnum || sym_off + sym_size > buf.len() {
            return false;
        }
        let str_hdr = e_shoff + str_idx * e_shentsize;
        let str_off = read_u64_le(buf, str_hdr + 24) as usize;
        let str_size = read_u64_le(buf, str_hdr + 32) as usize;
        if str_off + str_size > buf.len() {
            return false;
        }
        let strtab = &buf[str_off..str_off + str_size];
        let mut found = vec![false; required.len()];
        let count = sym_size / sym_entsize;
        for s in 0..count {
            let so = sym_off + s * sym_entsize;
            let st_name = read_u32_le(buf, so) as usize;
            let st_shndx = read_u16_le(buf, so + 6);
            if st_shndx == 0 || st_name >= strtab.len() {
                continue; // UND symbol (imported, not defined here)
            }
            let end = strtab[st_name..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| st_name + p)
                .unwrap_or(strtab.len());
            if let Ok(name) = std::str::from_utf8(&strtab[st_name..end]) {
                for (idx, req) in required.iter().enumerate() {
                    if !found[idx] && name == *req {
                        found[idx] = true;
                    }
                }
            }
        }
        return found.iter().all(|&x| x);
    }
    false
}

/// Discovers all app-bundled TLS libraries for a given Android package from:
/// 1. Installed APK native lib directories (`pm path <pkg>` -> `<apk_dir>/lib/arm64/*.so`) —
///    scans **all** `.so` files (catches `libttboringssl.so`, `libssl*.so`, `libcronet*.so`,
///    `libflutter.so`, custom vendor SSL wrappers) with fast size/name filtering.
/// 2. App's private dynamic data directories (`/data/user/<user_id>/<pkg>/app_xweb_data`,
///    `tinker`, `files`, `app_tbs`, etc.) so `libxwebcore.so` is attached **before** a Mini Program
///    sub-process (`appbrand0`) even launches!
/// 3. Currently running processes' `/proc/<pid>/maps` matching `target_uid`.
pub fn discover_package_tls_libraries(
    package: &str,
    target_uid: u32,
) -> (Vec<(PathBuf, String)>, Vec<BoringSslSecretProbe>) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();

    let mut add_candidate = |p: PathBuf, allow_any_so: bool| {
        if !p.is_file() {
            return;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        let low = name.to_ascii_lowercase();
        if !low.ends_with(".so") {
            return;
        }
        let name_match = low.contains("ssl")
            || low.contains("boring")
            || low.contains("cronet")
            || low.contains("flutter")
            || low.contains("xweb")
            || low.contains("tls")
            || low.contains("quic")
            || low.contains("curl")
            || low.contains("wolfssl")
            || low.contains("mbedtls")
            || low.contains("okcronet")
            || low.contains("net");
        if (allow_any_so || name_match) && seen.insert(p.clone()) {
            candidates.push(p);
        }
    };

    // 1. Scan APK's `lib/arm64` directory via `pm path <pkg>`
    if let Ok(out) = std::process::Command::new("pm")
        .args(["path", package])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(apk_str) = line.strip_prefix("package:") {
                let apk = Path::new(apk_str.trim());
                if let Some(parent) = apk.parent() {
                    for sub in ["lib/arm64", "lib/arm64-v8a"] {
                        let lib_dir = parent.join(sub);
                        if let Ok(rd) = std::fs::read_dir(&lib_dir) {
                            for e in rd.flatten() {
                                add_candidate(e.path(), false);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Scan app private dynamic extraction directories for user_id (catches WeChat XWeb/Tinker
    //    even before Mini Program `appbrand0` starts, works for both user 0 and clone user 999!)
    let user_id = target_uid / 100_000;
    let data_root = PathBuf::from(format!("/data/user/{user_id}/{package}"));
    for sub in [
        "app_xweb_data",
        "app_tbs",
        "tinker",
        "files/xweb",
        "app_webview",
    ] {
        let dir = data_root.join(sub);
        if dir.is_dir() {
            scan_dir_for_tls_libs(&dir, 4, &mut |p| add_candidate(p, false));
        }
    }

    // 3. Scan running processes belonging to `target_uid`
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            let status_path = e.path().join("status");
            let Ok(st) = std::fs::read_to_string(&status_path) else {
                continue;
            };
            let proc_uid = st
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u32>().ok());
            if proc_uid != Some(target_uid) {
                continue;
            }
            if let Ok(maps) = std::fs::read_to_string(e.path().join("maps")) {
                for line in maps.lines() {
                    if let Some(path_str) = line.split_whitespace().nth(5) {
                        if path_str.ends_with(".so")
                            && !path_str.starts_with("/apex/")
                            && !path_str.starts_with("/system/")
                            && !path_str.starts_with("/vendor/")
                        {
                            add_candidate(PathBuf::from(path_str), false);
                        }
                    }
                }
            }
        }
    }

    let mut openssl_libs = Vec::new();
    let mut boringssl_probes = Vec::new();
    let mut seen_boring_names = std::collections::BTreeSet::new();

    for path in candidates {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        // Skip tiny helper/wrapper .so (< 64 KiB cannot contain a real TLS library)
        if file_len < 64 * 1024 {
            continue;
        }

        // First try stripped/static BoringSSL `ssl_log_secret` XREF scan (works for libcronet,
        // libxwebcore, libflutter, libttboringssl, and any BoringSSL-based library!).
        let found_boring = if seen_boring_names.contains(&file_name) {
            false
        } else if let Ok(Some(probe)) = scan_aarch64_boringssl_log_secret(&path) {
            seen_boring_names.insert(file_name.clone());
            boringssl_probes.push(probe);
            true
        } else {
            false
        };

        // Also attach eCapture hook if the library defines exported OpenSSL symbols (`SSL_read`,
        // `SSL_write`, `SSL_set_fd`) — covers OpenSSL 1.1.x/3.x (WeChat libssl, DingTalk, Bilibili)
        // and any BoringSSL library that didn't hit `ssl_log_secret`.
        if !found_boring {
            if let Some(ver) = detect_exported_openssl_version(&path) {
                openssl_libs.push((path, ver));
            }
        }
    }

    (openssl_libs, boringssl_probes)
}

fn scan_dir_for_tls_libs(dir: &Path, max_depth: usize, cb: &mut impl FnMut(PathBuf)) {
    if max_depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_file() {
            if p.extension().and_then(|s| s.to_str()) == Some("so") {
                cb(p);
            }
        } else if p.is_dir() && !p.is_symlink() {
            scan_dir_for_tls_libs(&p, max_depth - 1, cb);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_subslice_correctly() {
        assert_eq!(find_subslice(b"abcCLIENT_RANDOM\0def", b"CLIENT_RANDOM\0"), Some(3));
        assert_eq!(find_subslice(b"short", b"longer_needle"), None);
    }

    #[test]
    fn handles_non_elf_gracefully() {
        let tmp = std::env::temp_dir().join("fricap_non_elf_test.bin");
        std::fs::write(&tmp, b"not an elf file at all").unwrap();
        assert!(scan_aarch64_boringssl_log_secret(&tmp).unwrap().is_none());
        let _ = std::fs::remove_file(&tmp);
    }
}
