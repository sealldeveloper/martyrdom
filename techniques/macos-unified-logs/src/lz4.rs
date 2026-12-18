//! Bounded pure-Rust LZ4 block decompressor and Apple `bv41`/`bv4-`/`bv4$`
//! ChunkSet stream decoder for macOS `.tracev3` `0x0000600d` chunks.

use thiserror::Error;

pub const BV41_MAGIC: &[u8; 4] = b"bv41";
pub const BV4_RAW_MAGIC: &[u8; 4] = b"bv4-";
pub const BV4_END_MAGIC: &[u8; 4] = b"bv4$";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Lz4Error {
    #[error("unsupported or truncated chunkset compression header")]
    InvalidHeader,
    #[error("decompressed chunk exceeds {limit} byte cap (requested {requested})")]
    DecompressionLimitExceeded { requested: usize, limit: usize },
    #[error("truncated LZ4 compressed block")]
    TruncatedBlock,
    #[error("invalid LZ4 match offset {offset} at output position {out_len}")]
    InvalidMatchOffset { offset: usize, out_len: usize },
    #[error("LZ4 block length overflow")]
    LengthOverflow,
    #[error("LZ4 decompressed size mismatch (expected {expected}, got {actual})")]
    SizeMismatch { expected: usize, actual: usize },
}

/// Decompresses an Apple `0x0000600d` ChunkSet payload containing one or more
/// `bv41` (LZ4 block) or `bv4-` (uncompressed) blocks terminated by `bv4$` or EOF.
pub fn decompress_chunkset(
    payload: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, Lz4Error> {
    if payload.len() < 4 {
        return Err(Lz4Error::InvalidHeader);
    }

    // Standard macOS 0x600d payloads start immediately with `bv41` or `bv4-`.
    // Some variants carry an 8-byte subheader before the `bv41`/`bv4-` stream.
    let mut pos = if is_bv4_block_magic(&payload[0..4]) {
        0usize
    } else if payload.len() >= 12 && is_bv4_block_magic(&payload[8..12]) {
        8usize
    } else {
        return Err(Lz4Error::InvalidHeader);
    };

    let mut out = Vec::new();
    let mut blocks_decoded = 0usize;

    while pos < payload.len() {
        let remaining = &payload[pos..];
        if remaining.len() < 4 {
            if blocks_decoded > 0 {
                break;
            }
            return Err(Lz4Error::TruncatedBlock);
        }

        let magic = &remaining[0..4];
        if magic == BV4_END_MAGIC {
            break;
        }

        if magic == BV41_MAGIC {
            if remaining.len() < 12 {
                return Err(Lz4Error::TruncatedBlock);
            }
            let uncompressed_size =
                u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]])
                    as usize;
            let compressed_size =
                u32::from_le_bytes([remaining[8], remaining[9], remaining[10], remaining[11]])
                    as usize;

            let total_after = out
                .len()
                .checked_add(uncompressed_size)
                .ok_or(Lz4Error::LengthOverflow)?;
            if total_after > max_decompressed_bytes {
                return Err(Lz4Error::DecompressionLimitExceeded {
                    requested: total_after,
                    limit: max_decompressed_bytes,
                });
            }

            let block_end = 12usize
                .checked_add(compressed_size)
                .ok_or(Lz4Error::LengthOverflow)?;
            if block_end > remaining.len() {
                return Err(Lz4Error::TruncatedBlock);
            }

            let compressed_slice = &remaining[12..block_end];
            let block_out_start = out.len();
            out.reserve(uncompressed_size);
            decompress_lz4_block_into(
                compressed_slice,
                &mut out,
                Some(block_out_start + uncompressed_size),
                max_decompressed_bytes,
            )?;

            let actual = out.len() - block_out_start;
            if actual != uncompressed_size {
                return Err(Lz4Error::SizeMismatch {
                    expected: uncompressed_size,
                    actual,
                });
            }

            pos += block_end;
            blocks_decoded += 1;
        } else if magic == BV4_RAW_MAGIC {
            if remaining.len() < 8 {
                return Err(Lz4Error::TruncatedBlock);
            }
            let uncompressed_size =
                u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]])
                    as usize;

            let total_after = out
                .len()
                .checked_add(uncompressed_size)
                .ok_or(Lz4Error::LengthOverflow)?;
            if total_after > max_decompressed_bytes {
                return Err(Lz4Error::DecompressionLimitExceeded {
                    requested: total_after,
                    limit: max_decompressed_bytes,
                });
            }

            let block_end = 8usize
                .checked_add(uncompressed_size)
                .ok_or(Lz4Error::LengthOverflow)?;
            if block_end > remaining.len() {
                return Err(Lz4Error::TruncatedBlock);
            }

            out.extend_from_slice(&remaining[8..block_end]);
            pos += block_end;
            blocks_decoded += 1;
        } else {
            if blocks_decoded > 0 {
                // Trailing zero padding after a decoded block.
                if remaining.iter().all(|&b| b == 0) {
                    break;
                }
            }
            return Err(Lz4Error::InvalidHeader);
        }
    }

    if blocks_decoded == 0 {
        return Err(Lz4Error::InvalidHeader);
    }

    Ok(out)
}

fn is_bv4_block_magic(bytes: &[u8]) -> bool {
    bytes == BV41_MAGIC || bytes == BV4_RAW_MAGIC
}

/// Decompresses a raw LZ4 block into a newly allocated vector, enforcing `max_output_bytes`.
pub fn decompress_lz4_block(
    src: &[u8],
    expected_size: Option<usize>,
    max_output_bytes: usize,
) -> Result<Vec<u8>, Lz4Error> {
    if let Some(expected) = expected_size
        && expected > max_output_bytes
    {
        return Err(Lz4Error::DecompressionLimitExceeded {
            requested: expected,
            limit: max_output_bytes,
        });
    }
    let mut out = Vec::with_capacity(expected_size.unwrap_or(0).min(max_output_bytes));
    decompress_lz4_block_into(src, &mut out, expected_size, max_output_bytes)?;
    Ok(out)
}

fn decompress_lz4_block_into(
    src: &[u8],
    out: &mut Vec<u8>,
    expected_total_out: Option<usize>,
    max_output_bytes: usize,
) -> Result<(), Lz4Error> {
    let cap = expected_total_out
        .map(|expected| expected.min(max_output_bytes))
        .unwrap_or(max_output_bytes);
    let mut pos = 0usize;

    while pos < src.len() {
        let token = src[pos];
        pos += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let extra = *src.get(pos).ok_or(Lz4Error::TruncatedBlock)?;
                pos += 1;
                lit_len = lit_len
                    .checked_add(extra as usize)
                    .ok_or(Lz4Error::LengthOverflow)?;
                if lit_len > max_output_bytes {
                    return Err(Lz4Error::DecompressionLimitExceeded {
                        requested: lit_len,
                        limit: max_output_bytes,
                    });
                }
                if extra != 255 {
                    break;
                }
            }
        }

        let lit_end = pos.checked_add(lit_len).ok_or(Lz4Error::LengthOverflow)?;
        if lit_end > src.len() {
            return Err(Lz4Error::TruncatedBlock);
        }
        let next_out = out
            .len()
            .checked_add(lit_len)
            .ok_or(Lz4Error::LengthOverflow)?;
        if next_out > cap {
            return Err(Lz4Error::DecompressionLimitExceeded {
                requested: next_out,
                limit: max_output_bytes,
            });
        }

        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;

        if pos == src.len() {
            break;
        }

        if pos + 2 > src.len() {
            return Err(Lz4Error::TruncatedBlock);
        }
        let offset = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos += 2;

        if offset == 0 || offset > out.len() {
            return Err(Lz4Error::InvalidMatchOffset {
                offset,
                out_len: out.len(),
            });
        }

        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let extra = *src.get(pos).ok_or(Lz4Error::TruncatedBlock)?;
                pos += 1;
                match_len = match_len
                    .checked_add(extra as usize)
                    .ok_or(Lz4Error::LengthOverflow)?;
                if match_len > max_output_bytes {
                    return Err(Lz4Error::DecompressionLimitExceeded {
                        requested: match_len,
                        limit: max_output_bytes,
                    });
                }
                if extra != 255 {
                    break;
                }
            }
        }

        let next_out = out
            .len()
            .checked_add(match_len)
            .ok_or(Lz4Error::LengthOverflow)?;
        if next_out > cap {
            return Err(Lz4Error::DecompressionLimitExceeded {
                requested: next_out,
                limit: max_output_bytes,
            });
        }

        let match_start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(match_start..match_start + match_len);
        } else {
            // Overlapping match (run-length style repetition).
            for i in 0..match_len {
                let b = out[match_start + (i % offset)];
                out.push(b);
            }
        }
    }

    Ok(())
}

/// Encodes `input` into an Apple `bv41` + `bv4$` LZ4-compressed ChunkSet payload.
/// Uses a simple greedy hash-match LZ4 block encoder suitable for test fixtures.
pub fn encode_bv41_chunkset(input: &[u8]) -> Vec<u8> {
    let compressed = encode_lz4_block(input);
    let mut out = Vec::with_capacity(12 + compressed.len() + 4);
    out.extend_from_slice(BV41_MAGIC);
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out.extend_from_slice(BV4_END_MAGIC);
    out
}

/// Pure-Rust LZ4 block compressor for deterministic fixture generation.
pub fn encode_lz4_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if input.is_empty() {
        return out;
    }

    let mut hash_table = [usize::MAX; 4096];
    let mut anchor = 0usize;
    let mut pos = 0usize;
    let limit = input.len().saturating_sub(12);

    while pos < limit {
        let h = hash4(&input[pos..pos + 4]);
        let candidate = hash_table[h];
        hash_table[h] = pos;

        if candidate != usize::MAX
            && pos > candidate
            && pos - candidate <= 65_535
            && input[candidate..candidate + 4] == input[pos..pos + 4]
        {
            let mut match_len = 4usize;
            while pos + match_len < input.len().saturating_sub(5)
                && input[candidate + match_len] == input[pos + match_len]
            {
                match_len += 1;
            }

            let lit_len = pos - anchor;
            let token_lit = lit_len.min(15) as u8;
            let token_match = (match_len - 4).min(15) as u8;
            out.push((token_lit << 4) | token_match);

            if lit_len >= 15 {
                let mut rem = lit_len - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            out.extend_from_slice(&input[anchor..pos]);

            let offset = (pos - candidate) as u16;
            out.extend_from_slice(&offset.to_le_bytes());

            if match_len - 4 >= 15 {
                let mut rem = match_len - 4 - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }

            pos += match_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    // Final literals sequence.
    let lit_len = input.len() - anchor;
    let token_lit = lit_len.min(15) as u8;
    out.push(token_lit << 4);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(&input[anchor..]);
    out
}

fn hash4(slice: &[u8]) -> usize {
    let v = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    ((v.wrapping_mul(2654435761)) >> 20) as usize & 0x0FFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_bv41_with_matches_and_overlapping_rle() {
        let mut data = Vec::new();
        for _ in 0..40 {
            data.extend_from_slice(b"com.apple.securityd authentication succeeded for user alice ");
        }
        data.extend(std::iter::repeat_n(b'A', 512));

        let encoded = encode_bv41_chunkset(&data);
        assert!(encoded.len() < data.len() / 2);
        let decoded = decompress_chunkset(&encoded, 1024 * 1024).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn decodes_bv4_raw_uncompressed_block() {
        let raw = b"hello uncompressed chunkset payload";
        let mut payload = Vec::new();
        payload.extend_from_slice(BV4_RAW_MAGIC);
        payload.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        payload.extend_from_slice(raw);
        payload.extend_from_slice(BV4_END_MAGIC);

        let decoded = decompress_chunkset(&payload, 1024).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn rejects_decompression_bomb_before_allocating() {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(BV41_MAGIC);
        // Claims 500 MiB uncompressed size with 4 bytes compressed payload.
        bomb.extend_from_slice(&(500u32 * 1024 * 1024).to_le_bytes());
        bomb.extend_from_slice(&4u32.to_le_bytes());
        bomb.extend_from_slice(&[0x10, b'A', 0x01, 0x00]);

        let err = decompress_chunkset(&bomb, 64 * 1024).unwrap_err();
        assert!(matches!(err, Lz4Error::DecompressionLimitExceeded { .. }));
    }

    #[test]
    fn rejects_invalid_match_offset_without_panicking() {
        // Token: 1 literal ('A'), match offset 0 (invalid)
        let bad = [0x10, b'A', 0x00, 0x00];
        let err = decompress_lz4_block(&bad, None, 1024).unwrap_err();
        assert!(matches!(err, Lz4Error::InvalidMatchOffset { .. }));
    }
}
