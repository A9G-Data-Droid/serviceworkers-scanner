use crate::types::SimpleCacheParseOutput;

const SIMPLE_INITIAL_MAGIC: u64 = 0xfcfb6d1ba7725c30;
const SIMPLE_FINAL_MAGIC: u64 = 0xf4fa6f45970d41d8;
const SIMPLE_HEADER_SIZE: usize = 24;
const SIMPLE_EOF_SIZE: usize = 24;
const FLAG_HAS_CRC32: u32 = 1 << 0;
const FLAG_HAS_KEY_SHA256: u32 = 1 << 1;

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffffffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xedb88320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn parse_stream0_headers(stream0: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let needle = b"HTTP/";
    let Some(pos) = stream0.windows(needle.len()).position(|w| w == needle) else {
        return (None, None, None);
    };
    let slice = &stream0[pos..];
    let end = slice
        .windows(2)
        .position(|w| w == [0, 0])
        .unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]);
    let mut lines = Vec::new();
    let mut content_type = None;
    let mut content_encoding = None;

    for raw in text.split('\0') {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        lines.push(line.to_string());
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim().to_ascii_lowercase();
            let v = val.trim().to_string();
            if n == "content-type" {
                content_type = Some(v);
            } else if n == "content-encoding" {
                content_encoding = Some(v);
            }
        }
    }

    let raw = if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    };
    (raw, content_type, content_encoding)
}

/// Bounds-checked pure-Rust Chromium Simple Cache `_0` binary parser.
/// Handles real Chromium `eof1.stream_size = 0` properly and verifies Stream 1 CRC-32.
pub fn parse_simple_cache_bytes(buf: &[u8]) -> SimpleCacheParseOutput {
    let fail = SimpleCacheParseOutput {
        ok: false,
        key: String::new(),
        http_headers_raw: None,
        content_type: None,
        content_encoding: None,
        stream1_offset: 0,
        stream1_length: 0,
        crc_valid: None,
    };

    if buf.len() < SIMPLE_HEADER_SIZE + SIMPLE_EOF_SIZE {
        return fail;
    }
    if read_u64_le(buf, 0) != Some(SIMPLE_INITIAL_MAGIC) {
        return fail;
    }
    let Some(key_len) = read_u32_le(buf, 12).map(|v| v as usize) else {
        return fail;
    };
    let Some(key_end) = SIMPLE_HEADER_SIZE.checked_add(key_len) else {
        return fail;
    };
    if key_end > buf.len().saturating_sub(SIMPLE_EOF_SIZE) {
        return fail;
    }
    let key = String::from_utf8_lossy(&buf[SIMPLE_HEADER_SIZE..key_end]).to_string();

    let eof0_off = buf.len() - SIMPLE_EOF_SIZE;
    if read_u64_le(buf, eof0_off) != Some(SIMPLE_FINAL_MAGIC) {
        return fail;
    }
    let eof0_flags = read_u32_le(buf, eof0_off + 8).unwrap_or(0);
    let stream0_size = read_u32_le(buf, eof0_off + 16).unwrap_or(0) as usize;
    let sha_size = if (eof0_flags & FLAG_HAS_KEY_SHA256) != 0 {
        32
    } else {
        0
    };

    let Some(stream0_end) = eof0_off.checked_sub(sha_size) else {
        return fail;
    };
    let Some(stream0_start) = stream0_end.checked_sub(stream0_size) else {
        return fail;
    };
    if stream0_start < key_end {
        return fail;
    }

    let (http_headers_raw, content_type, content_encoding) =
        parse_stream0_headers(&buf[stream0_start..stream0_end]);

    // Stream 1 spans directly from key_end to eof1_off (real Chromium sets eof1.stream_size = 0)
    let mut crc_valid = None;
    let stream1_end = if stream0_start >= key_end + SIMPLE_EOF_SIZE {
        let eof1_off = stream0_start - SIMPLE_EOF_SIZE;
        if read_u64_le(buf, eof1_off) == Some(SIMPLE_FINAL_MAGIC) {
            let eof1_flags = read_u32_le(buf, eof1_off + 8).unwrap_or(0);
            if (eof1_flags & FLAG_HAS_CRC32) != 0 {
                let expected = read_u32_le(buf, eof1_off + 12).unwrap_or(0);
                crc_valid = Some(ieee_crc32(&buf[key_end..eof1_off]) == expected);
            }
            eof1_off
        } else {
            stream0_start
        }
    } else {
        stream0_start
    };

    SimpleCacheParseOutput {
        ok: true,
        key,
        http_headers_raw,
        content_type,
        content_encoding,
        stream1_offset: key_end,
        stream1_length: stream1_end.saturating_sub(key_end),
        crc_valid,
    }
}

const SNAPPY_IDENTIFIER: &[u8] = &[0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y'];

/// Raw Castagnoli CRC-32C starting at 0xFFFFFFFF WITHOUT final bitwise inversion.
/// Standard RFC Snappy uses `!raw_crc32c(data)`, while Mozilla Gecko's
/// `xpcom/io/SnappyFrameUtils.cpp` (`ComputeCrc32c(~0, data, len)`) omits the final `~`.
fn raw_crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffffffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0x82f63b78 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn mask_snappy_crc(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282ead8)
}

fn verify_snappy_chunk_checksum(expected_masked: u32, uncompressed: &[u8]) -> bool {
    let raw = raw_crc32c(uncompressed);
    let rfc_masked = mask_snappy_crc(!raw);
    let mozilla_masked = mask_snappy_crc(raw);
    expected_masked == rfc_masked || expected_masked == mozilla_masked
}

/// Bounds-checked pure-Rust Snappy Framed Stream decompressor (used by Firefox morgue `.final` files).
/// Validates checksums against BOTH RFC-standard Snappy CRC-32C and Mozilla Gecko's un-inverted CRC-32C,
/// and caps output at 32 MiB to prevent decompression bomb DoS inside WASM linear memory.
pub fn decompress_snappy_framed_bytes(input: &[u8]) -> Result<Vec<u8>, String> {
    if !input.starts_with(SNAPPY_IDENTIFIER) {
        return Ok(input.to_vec());
    }

    const MAX_OUTPUT: usize = 32 * 1024 * 1024;
    let mut decoder = snap::raw::Decoder::new();
    let mut out = Vec::new();
    let mut offset = 0usize;

    while offset + 4 <= input.len() {
        let chunk_type = input[offset];
        let chunk_len = (input[offset + 1] as usize)
            | ((input[offset + 2] as usize) << 8)
            | ((input[offset + 3] as usize) << 16);
        offset += 4;

        let Some(end) = offset.checked_add(chunk_len) else {
            return Err("Snappy framed chunk length overflow".to_string());
        };
        if end > input.len() {
            return Err(format!(
                "Truncated Snappy framed chunk (need {end} bytes, have {})",
                input.len()
            ));
        }

        let payload = &input[offset..end];
        offset = end;

        match chunk_type {
            0xff => {
                // Stream identifier chunk
                if payload != b"sNaPpY" {
                    return Err("Invalid Snappy stream identifier payload".to_string());
                }
            }
            0x00 => {
                // Compressed data chunk: [4-byte masked CRC32C][raw snappy block]
                if payload.len() < 4 {
                    return Err("Truncated Snappy compressed chunk header".to_string());
                }
                let expected_crc =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let compressed = &payload[4..];
                let expected_len = snap::raw::decompress_len(compressed)
                    .map_err(|e| format!("Snappy raw header error: {e}"))?;
                if out.len().saturating_add(expected_len) > MAX_OUTPUT {
                    return Err(
                        "Snappy decompressed payload exceeded 32 MiB safety limit".to_string()
                    );
                }
                let decompressed = decoder
                    .decompress_vec(compressed)
                    .map_err(|e| format!("Snappy raw decompression error: {e}"))?;
                if !verify_snappy_chunk_checksum(expected_crc, &decompressed) {
                    return Err(format!(
                        "Snappy framed checksum mismatch (header={expected_crc})"
                    ));
                }
                out.extend_from_slice(&decompressed);
            }
            0x01 => {
                // Uncompressed data chunk: [4-byte masked CRC32C][raw bytes]
                if payload.len() < 4 {
                    return Err("Truncated Snappy uncompressed chunk header".to_string());
                }
                let expected_crc =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let raw_data = &payload[4..];
                if out.len().saturating_add(raw_data.len()) > MAX_OUTPUT {
                    return Err(
                        "Snappy decompressed payload exceeded 32 MiB safety limit".to_string()
                    );
                }
                if !verify_snappy_chunk_checksum(expected_crc, raw_data) {
                    return Err(format!(
                        "Snappy framed uncompressed checksum mismatch (header={expected_crc})"
                    ));
                }
                out.extend_from_slice(raw_data);
            }
            0xfe | 0x80..=0xfd => {
                // Padding / skippable chunk
            }
            other => {
                return Err(format!(
                    "Unsupported unskippable Snappy framed chunk type: 0x{other:02x}"
                ));
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_simple_cache(key: &[u8], body: &[u8], corrupt_crc: bool) -> Vec<u8> {
        let mut out = Vec::new();
        // Header (24 bytes)
        out.extend_from_slice(&SIMPLE_INITIAL_MAGIC.to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(&ieee_crc32(key).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        // Key + Stream 1 body
        out.extend_from_slice(key);
        out.extend_from_slice(body);
        // EOF 1 (24 bytes, stream_size = 0 matching Chromium)
        out.extend_from_slice(&SIMPLE_FINAL_MAGIC.to_le_bytes());
        out.extend_from_slice(&FLAG_HAS_CRC32.to_le_bytes());
        let crc = if corrupt_crc {
            ieee_crc32(body) ^ 0xdead_beef
        } else {
            ieee_crc32(body)
        };
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        // Stream 0 headers
        let stream0 = b"\0\0\0\0HTTP/1.1 200 OK\0Content-Type: application/javascript\0Content-Encoding: gzip\0\0";
        out.extend_from_slice(stream0);
        // Optional 32-byte key SHA-256 placeholder
        out.extend_from_slice(&[0xaa; 32]);
        // EOF 0 (24 bytes)
        out.extend_from_slice(&SIMPLE_FINAL_MAGIC.to_le_bytes());
        out.extend_from_slice(&(FLAG_HAS_CRC32 | FLAG_HAS_KEY_SHA256).to_le_bytes());
        out.extend_from_slice(&ieee_crc32(stream0).to_le_bytes());
        out.extend_from_slice(&(stream0.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    fn build_snappy_framed(raw: &[u8], mozilla_crc: bool) -> Vec<u8> {
        let mut out = SNAPPY_IDENTIFIER.to_vec();
        let compressed = snap::raw::Encoder::new().compress_vec(raw).unwrap();
        let raw_crc = raw_crc32c(raw);
        let masked = mask_snappy_crc(if mozilla_crc { raw_crc } else { !raw_crc });
        let chunk_len = compressed.len() + 4;
        out.push(0x00);
        out.push((chunk_len & 0xff) as u8);
        out.push(((chunk_len >> 8) & 0xff) as u8);
        out.push(((chunk_len >> 16) & 0xff) as u8);
        out.extend_from_slice(&masked.to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    fn parses_valid_and_corrupt_simple_cache_safely() {
        let body = b"self.addEventListener('fetch', () => {});";
        let valid = build_simple_cache(b"301", body, false);
        let parsed = parse_simple_cache_bytes(&valid);
        assert!(parsed.ok);
        assert_eq!(parsed.key, "301");
        assert_eq!(parsed.content_type.as_deref(), Some("application/javascript"));
        assert_eq!(parsed.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(parsed.crc_valid, Some(true));
        assert_eq!(
            &valid[parsed.stream1_offset..parsed.stream1_offset + parsed.stream1_length],
            body
        );

        let corrupt = build_simple_cache(b"301", body, true);
        let parsed_corrupt = parse_simple_cache_bytes(&corrupt);
        assert!(parsed_corrupt.ok);
        assert_eq!(parsed_corrupt.crc_valid, Some(false));

        // Truncated / wrong magic / absurd key_len never panics
        assert!(!parse_simple_cache_bytes(b"short").ok);
        let mut bad_key_len = valid.clone();
        bad_key_len[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!parse_simple_cache_bytes(&bad_key_len).ok);
    }

    #[test]
    fn decompresses_rfc_and_mozilla_snappy_and_blocks_decompression_bombs() {
        let payload = b"console.log('hello service worker');".repeat(30);
        let rfc = build_snappy_framed(&payload, false);
        assert_eq!(decompress_snappy_framed_bytes(&rfc).unwrap(), payload);

        let moz = build_snappy_framed(&payload, true);
        assert_eq!(decompress_snappy_framed_bytes(&moz).unwrap(), payload);

        // Bad checksum fails cleanly
        let mut bad_crc = rfc.clone();
        bad_crc[14] ^= 0xff;
        assert!(decompress_snappy_framed_bytes(&bad_crc).is_err());

        // Unsupported chunk type fails cleanly
        let mut bad_chunk = SNAPPY_IDENTIFIER.to_vec();
        bad_chunk.extend_from_slice(&[0x42, 0x00, 0x00, 0x00]);
        assert!(decompress_snappy_framed_bytes(&bad_chunk).is_err());

        // Decompression bomb exceeding 32 MiB is rejected before exhausting memory
        let mut bomb = SNAPPY_IDENTIFIER.to_vec();
        let big_zeros = vec![0u8; 64 * 1024];
        let compressed_64k = snap::raw::Encoder::new()
            .compress_vec(&big_zeros)
            .unwrap();
        let masked = mask_snappy_crc(!raw_crc32c(&big_zeros));
        let chunk_len = compressed_64k.len() + 4;
        // 520 * 64 KiB = 32.5 MiB > 32 MiB limit
        for _ in 0..520 {
            bomb.push(0x00);
            bomb.push((chunk_len & 0xff) as u8);
            bomb.push(((chunk_len >> 8) & 0xff) as u8);
            bomb.push(((chunk_len >> 16) & 0xff) as u8);
            bomb.extend_from_slice(&masked.to_le_bytes());
            bomb.extend_from_slice(&compressed_64k);
        }
        let err = decompress_snappy_framed_bytes(&bomb).unwrap_err();
        assert!(err.contains("32 MiB"));
    }
}
