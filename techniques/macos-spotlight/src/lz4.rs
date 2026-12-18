//! Pure-Rust bounded LZ4 block and Apple `bv41` chunked LZ4 decompressor.

use thiserror::Error;

pub const BV41_MAGIC: &[u8; 4] = b"bv41";
pub const BV4_END_MAGIC: &[u8; 4] = b"bv4$";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Lz4Error {
    #[error("truncated LZ4 input")]
    TruncatedInput,
    #[error("invalid LZ4 back-reference offset ({offset} > output length {out_len})")]
    InvalidOffset { offset: usize, out_len: usize },
    #[error("LZ4 decompressed output exceeded maximum bound ({limit} bytes)")]
    OutputLimitExceeded { limit: usize },
    #[error("invalid Apple bv41 LZ4 framing")]
    InvalidBv41Frame,
    #[error("LZ4 decompressed length mismatch (expected {expected}, got {actual})")]
    LengthMismatch { expected: usize, actual: usize },
}

/// Decompress a standard raw LZ4 block into a freshly allocated buffer bounded by `max_output`.
pub fn decompress_lz4_block(input: &[u8], max_output: usize) -> Result<Vec<u8>, Lz4Error> {
    let mut output = Vec::with_capacity(input.len().min(max_output));
    decompress_lz4_block_into(input, &mut output, max_output)?;
    Ok(output)
}

/// Append decompressed raw LZ4 block bytes to `output`, never allowing `output.len()` to exceed `max_total_output`.
pub fn decompress_lz4_block_into(
    input: &[u8],
    output: &mut Vec<u8>,
    max_total_output: usize,
) -> Result<(), Lz4Error> {
    let mut pos = 0usize;
    while pos < input.len() {
        let token = input[pos];
        pos += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let extra = *input.get(pos).ok_or(Lz4Error::TruncatedInput)? as usize;
                pos += 1;
                lit_len = lit_len
                    .checked_add(extra)
                    .ok_or(Lz4Error::OutputLimitExceeded {
                        limit: max_total_output,
                    })?;
                if extra != 255 {
                    break;
                }
            }
        }

        let lit_end = pos.checked_add(lit_len).ok_or(Lz4Error::TruncatedInput)?;
        if lit_end > input.len() {
            return Err(Lz4Error::TruncatedInput);
        }
        let next_out = output
            .len()
            .checked_add(lit_len)
            .ok_or(Lz4Error::OutputLimitExceeded {
                limit: max_total_output,
            })?;
        if next_out > max_total_output {
            return Err(Lz4Error::OutputLimitExceeded {
                limit: max_total_output,
            });
        }
        output.extend_from_slice(&input[pos..lit_end]);
        pos = lit_end;

        // Per LZ4 block format spec, the last sequence contains only literals.
        if pos == input.len() {
            break;
        }

        if pos + 2 > input.len() {
            return Err(Lz4Error::TruncatedInput);
        }
        let offset = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2;
        if offset == 0 || offset > output.len() {
            return Err(Lz4Error::InvalidOffset {
                offset,
                out_len: output.len(),
            });
        }

        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let extra = *input.get(pos).ok_or(Lz4Error::TruncatedInput)? as usize;
                pos += 1;
                match_len = match_len
                    .checked_add(extra)
                    .ok_or(Lz4Error::OutputLimitExceeded {
                        limit: max_total_output,
                    })?;
                if extra != 255 {
                    break;
                }
            }
        }

        let next_out = output
            .len()
            .checked_add(match_len)
            .ok_or(Lz4Error::OutputLimitExceeded {
                limit: max_total_output,
            })?;
        if next_out > max_total_output {
            return Err(Lz4Error::OutputLimitExceeded {
                limit: max_total_output,
            });
        }

        // Byte-by-byte copy handles overlapping RLE matches (offset < match_len) accurately.
        let start = output.len() - offset;
        for i in 0..match_len {
            let byte = output[start + i];
            output.push(byte);
        }
    }
    Ok(())
}

/// Decompress Apple `bv41` framed LZ4 stream (one or more `bv41` chunks terminated by optional `bv4$`).
pub fn decompress_apple_bv41(input: &[u8], max_output: usize) -> Result<Vec<u8>, Lz4Error> {
    if input.len() < 12 || &input[..4] != BV41_MAGIC {
        return Err(Lz4Error::InvalidBv41Frame);
    }
    let mut output = Vec::new();
    let mut pos = 0usize;
    let mut chunks = 0usize;

    while pos < input.len() {
        let remaining = &input[pos..];
        if remaining.len() >= 4 && &remaining[..4] == BV4_END_MAGIC {
            break;
        }
        if remaining.iter().all(|&b| b == 0) && chunks > 0 {
            break;
        }
        if remaining.len() < 12 || &remaining[..4] != BV41_MAGIC {
            return Err(Lz4Error::InvalidBv41Frame);
        }

        let uncompressed_size =
            u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]]) as usize;
        let compressed_size =
            u32::from_le_bytes([remaining[8], remaining[9], remaining[10], remaining[11]]) as usize;
        pos += 12;

        let chunk_end = pos
            .checked_add(compressed_size)
            .ok_or(Lz4Error::TruncatedInput)?;
        if chunk_end > input.len() {
            return Err(Lz4Error::TruncatedInput);
        }

        let expected_total = output
            .len()
            .checked_add(uncompressed_size)
            .ok_or(Lz4Error::OutputLimitExceeded { limit: max_output })?;
        if expected_total > max_output {
            return Err(Lz4Error::OutputLimitExceeded { limit: max_output });
        }

        let before = output.len();
        decompress_lz4_block_into(&input[pos..chunk_end], &mut output, expected_total)?;
        let produced = output.len() - before;
        if produced != uncompressed_size {
            return Err(Lz4Error::LengthMismatch {
                expected: uncompressed_size,
                actual: produced,
            });
        }
        pos = chunk_end;
        chunks += 1;
    }

    Ok(output)
}

/// Simple pure-Rust raw LZ4 block compressor (used by tests to build valid LZ4 and `bv41` fixtures).
pub fn compress_lz4_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if input.is_empty() {
        return out;
    }

    let mut pos = 0usize;
    let mut anchor = 0usize;

    while pos + 4 <= input.len() {
        let search_start = pos.saturating_sub(65_535);
        let mut best_offset = 0usize;
        let mut best_len = 0usize;

        let mut cand = pos;
        let mut steps = 0usize;
        while cand > search_start && steps < 256 {
            cand -= 1;
            steps += 1;
            if input[cand] == input[pos]
                && input[cand + 1] == input[pos + 1]
                && input[cand + 2] == input[pos + 2]
                && input[cand + 3] == input[pos + 3]
            {
                let mut len = 4usize;
                while pos + len < input.len() && input[cand + len] == input[pos + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_offset = pos - cand;
                    if best_len >= 64 {
                        break;
                    }
                }
            }
        }

        if best_len >= 4 {
            let lit_len = pos - anchor;
            let match_extra = best_len - 4;
            let token = ((lit_len.min(15) as u8) << 4) | (match_extra.min(15) as u8);
            out.push(token);
            if lit_len >= 15 {
                let mut rem = lit_len - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            out.extend_from_slice(&input[anchor..pos]);
            out.extend_from_slice(&(best_offset as u16).to_le_bytes());
            if match_extra >= 15 {
                let mut rem = match_extra - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            pos += best_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    let lit_len = input.len() - anchor;
    if lit_len > 0 || out.is_empty() {
        let token = (lit_len.min(15) as u8) << 4;
        out.push(token);
        if lit_len >= 15 {
            let mut rem = lit_len - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(&input[anchor..]);
    }
    out
}

/// Frame raw bytes into Apple `bv41` LZ4 format with `bv4$` trailer.
pub fn compress_apple_bv41(input: &[u8]) -> Vec<u8> {
    let compressed = compress_lz4_block(input);
    let mut out = Vec::with_capacity(12 + compressed.len() + 4);
    out.extend_from_slice(BV41_MAGIC);
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out.extend_from_slice(BV4_END_MAGIC);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_lz4_block_and_bv41() {
        let payload = b"kMDItemFSName\0report.pdf\0kMDItemWhereFroms\0https://example.org/report.pdf\0\
                        kMDItemFSName\0report.pdf\0kMDItemWhereFroms\0https://example.org/report.pdf\0\
                        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let raw_lz4 = compress_lz4_block(payload);
        assert!(raw_lz4.len() < payload.len());
        let decoded_raw = decompress_lz4_block(&raw_lz4, 1024).expect("decompress raw lz4");
        assert_eq!(decoded_raw, payload);

        let bv41 = compress_apple_bv41(payload);
        let decoded_bv41 = decompress_apple_bv41(&bv41, 1024).expect("decompress bv41");
        assert_eq!(decoded_bv41, payload);
    }

    #[test]
    fn lz4_enforces_output_bound() {
        let payload = vec![b'A'; 4096];
        let compressed = compress_lz4_block(&payload);
        assert!(matches!(
            decompress_lz4_block(&compressed, 512),
            Err(Lz4Error::OutputLimitExceeded { limit: 512 })
        ));
    }

    #[test]
    fn lz4_rejects_invalid_back_reference() {
        // 1 literal byte 'X', match offset 99 (out of bounds), match length 4
        let bad = [0x10u8, b'X', 99, 0];
        assert!(matches!(
            decompress_lz4_block(&bad, 1024),
            Err(Lz4Error::InvalidOffset {
                offset: 99,
                out_len: 1
            })
        ));
    }
}
