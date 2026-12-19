//! Apple Spotlight prefix-coded variable-length integer (varint) encoding and bounded slice cursor.

/// Error returned when decoding Spotlight varints or reading from a bounded slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarintError {
    UnexpectedEof,
}

/// Decode one Apple Spotlight variable-length integer starting at `data[*pos]`.
///
/// Encoding (leading 1-bits in first byte determine extra trailing big-endian bytes):
/// - `0xxxxxxx` -> 1 byte  (7-bit value)
/// - `10xxxxxx` -> 2 bytes (14-bit value)
/// - `110xxxxx` -> 3 bytes (21-bit value)
/// - `1110xxxx` -> 4 bytes (28-bit value)
/// - `11110xxx` -> 5 bytes (35-bit value)
/// - `111110xx` -> 6 bytes (42-bit value)
/// - `1111110x` -> 7 bytes (49-bit value)
/// - `11111110` (`0xFE`) -> 8 bytes (56-bit value, 7 trailing BE bytes)
/// - `11111111` (`0xFF`) -> 9 bytes (64-bit value, 8 trailing BE bytes)
pub fn read_spotlight_varint(data: &[u8], pos: &mut usize) -> Result<u64, VarintError> {
    let first = *data.get(*pos).ok_or(VarintError::UnexpectedEof)?;
    let extra = first.leading_ones() as usize;
    let total = 1usize + extra;
    let end = pos.checked_add(total).ok_or(VarintError::UnexpectedEof)?;
    if end > data.len() {
        return Err(VarintError::UnexpectedEof);
    }

    let mut value: u64 = if extra >= 7 {
        0
    } else {
        (first & (0x7Fu8 >> extra)) as u64
    };
    for &byte in &data[*pos + 1..end] {
        value = (value << 8) | (byte as u64);
    }
    *pos = end;
    Ok(value)
}

/// Encode a 64-bit unsigned integer into Apple Spotlight variable-length integer format.
pub fn write_spotlight_varint(value: u64, out: &mut Vec<u8>) {
    if value < (1u64 << 7) {
        out.push(value as u8);
    } else if value < (1u64 << 14) {
        out.push(0x80 | ((value >> 8) as u8));
        out.push(value as u8);
    } else if value < (1u64 << 21) {
        out.push(0xC0 | ((value >> 16) as u8));
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 28) {
        out.push(0xE0 | ((value >> 24) as u8));
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 35) {
        out.push(0xF0 | ((value >> 32) as u8));
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 42) {
        out.push(0xF8 | ((value >> 40) as u8));
        out.push((value >> 32) as u8);
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 49) {
        out.push(0xFC | ((value >> 48) as u8));
        out.push((value >> 40) as u8);
        out.push((value >> 32) as u8);
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 56) {
        out.push(0xFE);
        let bytes = value.to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_spotlight_varints_across_all_widths() {
        let samples = [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            (1u64 << 21) - 1,
            1u64 << 21,
            (1u64 << 28) - 1,
            1u64 << 28,
            (1u64 << 35) - 1,
            1u64 << 35,
            (1u64 << 42) - 1,
            1u64 << 42,
            (1u64 << 49) - 1,
            1u64 << 49,
            (1u64 << 56) - 1,
            1u64 << 56,
            u64::MAX,
        ];
        for &value in &samples {
            let mut buf = Vec::new();
            write_spotlight_varint(value, &mut buf);
            let mut pos = 0;
            let decoded = read_spotlight_varint(&buf, &mut pos).expect("decode varint");
            assert_eq!(decoded, value);
            assert_eq!(pos, buf.len());
        }
    }

    #[test]
    fn truncated_varint_returns_eof() {
        let mut pos = 0;
        assert_eq!(
            read_spotlight_varint(&[0xFF, 0x01, 0x02], &mut pos),
            Err(VarintError::UnexpectedEof)
        );
        let mut empty_pos = 0;
        assert_eq!(
            read_spotlight_varint(&[], &mut empty_pos),
            Err(VarintError::UnexpectedEof)
        );
    }
}
