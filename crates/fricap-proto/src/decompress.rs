use std::io::Read;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

/// Hard ceiling to prevent zip/gzip/brotli decompression bombs from OOMing mobile devices.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Attempts to decompress an HTTP body according to `content_encoding`.
/// Falls back to returning the original bytes if decompression fails or encoding is unknown.
pub fn decompress_body(data: &[u8], content_encoding: &str) -> (Bytes, bool) {
    if data.is_empty() {
        return (Bytes::new(), false);
    }
    let enc = content_encoding
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match enc.as_str() {
        "gzip" | "x-gzip" => read_bounded(GzDecoder::new(data))
            .map(|b| (b, true))
            .unwrap_or_else(|| (Bytes::copy_from_slice(data), false)),
        "deflate" => read_bounded(ZlibDecoder::new(data))
            .or_else(|| read_bounded(DeflateDecoder::new(data)))
            .map(|b| (b, true))
            .unwrap_or_else(|| (Bytes::copy_from_slice(data), false)),
        "br" => read_bounded(brotli::Decompressor::new(data, 4096))
            .map(|b| (b, true))
            .unwrap_or_else(|| (Bytes::copy_from_slice(data), false)),
        "zstd" => ruzstd::decoding::StreamingDecoder::new(data)
            .ok()
            .and_then(read_bounded)
            .map(|b| (b, true))
            .unwrap_or_else(|| (Bytes::copy_from_slice(data), false)),
        _ => (Bytes::copy_from_slice(data), false),
    }
}

fn read_bounded<R: Read>(reader: R) -> Option<Bytes> {
    let mut out = Vec::new();
    reader
        .take((MAX_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .ok()?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        out.truncate(MAX_DECOMPRESSED_BYTES);
    }
    Some(Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn decompresses_gzip() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"{\"hello\":\"fricap\"}").unwrap();
        let gz = enc.finish().unwrap();
        let (out, ok) = decompress_body(&gz, "gzip");
        assert!(ok);
        assert_eq!(&out[..], b"{\"hello\":\"fricap\"}");
    }
}
