use crate::PluginError;

const MAGIC: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
const AES256: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const AES_KDF3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const AES_KDF4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];
const MAX_AES_ROUNDS: u64 = 10_000_000;
const MAX_ARGON_ITERATIONS: u64 = 20;
const MAX_ARGON_MEMORY: u64 = 512 * 1024 * 1024;
const MAX_ARGON_PARALLELISM: u32 = 16;

pub fn validate_header(bytes: &[u8]) -> Result<String, PluginError> {
    if bytes.len() < 12 || bytes[..8] != MAGIC {
        return Err(PluginError::UnsupportedDatabase);
    }
    let version = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| PluginError::UnsupportedDatabase)?,
    );
    let major = version >> 16;
    let minor = version & 0xffff;
    match major {
        3 if minor <= 1 => validate_kdbx3(bytes, minor),
        4 if minor <= 1 => validate_kdbx4(bytes, minor),
        _ => Err(PluginError::UnsupportedDatabase),
    }
}

fn validate_kdbx3(bytes: &[u8], minor: u32) -> Result<String, PluginError> {
    let mut offset = 12usize;
    let mut rounds = None;
    let mut cipher = None;
    let mut ended = false;
    while offset.checked_add(3).is_some_and(|end| end <= bytes.len()) {
        let id = bytes[offset];
        let len = u16::from_le_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
        offset += 3;
        let end = offset
            .checked_add(len)
            .ok_or(PluginError::UnsupportedDatabase)?;
        if end > bytes.len() {
            return Err(PluginError::UnsupportedDatabase);
        }
        let value = &bytes[offset..end];
        offset = end;
        match id {
            0 => {
                if value != b"\r\n\r\n" {
                    return Err(PluginError::UnsupportedDatabase);
                }
                ended = true;
                break;
            }
            2 => {
                if value.len() != 16 {
                    return Err(PluginError::UnsupportedDatabase);
                }
                cipher = Some(value);
            }
            6 => {
                if value.len() != 8 {
                    return Err(PluginError::UnsupportedDatabase);
                }
                rounds = Some(u64::from_le_bytes(
                    value
                        .try_into()
                        .map_err(|_| PluginError::UnsupportedDatabase)?,
                ));
            }
            _ => {}
        }
    }
    if !ended || cipher != Some(AES256.as_slice()) {
        return Err(PluginError::UnsupportedDatabase);
    }
    if rounds.is_none_or(|value| value == 0 || value > MAX_AES_ROUNDS) {
        return Err(PluginError::WorkFactor);
    }
    Ok(format!("3.{minor}"))
}

fn validate_kdbx4(bytes: &[u8], minor: u32) -> Result<String, PluginError> {
    let mut offset = 12usize;
    let mut dictionary = None;
    let mut cipher = None;
    let mut ended = false;
    while offset.checked_add(5).is_some_and(|end| end <= bytes.len()) {
        let id = bytes[offset];
        let raw = i32::from_le_bytes(
            bytes[offset + 1..offset + 5]
                .try_into()
                .map_err(|_| PluginError::UnsupportedDatabase)?,
        );
        offset += 5;
        if raw < 0 {
            return Err(PluginError::UnsupportedDatabase);
        }
        let end = offset
            .checked_add(raw as usize)
            .ok_or(PluginError::UnsupportedDatabase)?;
        if end > bytes.len() {
            return Err(PluginError::UnsupportedDatabase);
        }
        let value = &bytes[offset..end];
        offset = end;
        match id {
            0 => {
                if value != b"\r\n\r\n" {
                    return Err(PluginError::UnsupportedDatabase);
                }
                ended = true;
                break;
            }
            2 => {
                if value.len() != 16 {
                    return Err(PluginError::UnsupportedDatabase);
                }
                cipher = Some(value);
            }
            11 => dictionary = Some(value),
            _ => {}
        }
    }
    if !ended || !matches!(cipher, Some(value) if value==AES256 || value==CHACHA20) {
        return Err(PluginError::UnsupportedDatabase);
    }
    validate_dictionary(dictionary.ok_or(PluginError::UnsupportedDatabase)?)?;
    Ok(format!("4.{minor}"))
}

fn validate_dictionary(bytes: &[u8]) -> Result<(), PluginError> {
    if bytes.len() < 2 || u16::from_le_bytes([bytes[0], bytes[1]]) != 0x0100 {
        return Err(PluginError::UnsupportedDatabase);
    }
    let mut offset = 2usize;
    let mut uuid = None;
    let mut rounds = None;
    let mut iterations = None;
    let mut memory = None;
    let mut parallelism = None;
    let mut ended = false;
    while offset < bytes.len() {
        let kind = bytes[offset];
        offset += 1;
        if kind == 0 {
            ended = true;
            break;
        }
        let key_len = take_i32(bytes, &mut offset)?;
        if !(0..=64).contains(&key_len) {
            return Err(PluginError::UnsupportedDatabase);
        }
        let key_end = offset
            .checked_add(key_len as usize)
            .ok_or(PluginError::UnsupportedDatabase)?;
        let key = bytes
            .get(offset..key_end)
            .ok_or(PluginError::UnsupportedDatabase)?;
        offset = key_end;
        let value_len = take_i32(bytes, &mut offset)?;
        if !(0..=1024).contains(&value_len) {
            return Err(PluginError::UnsupportedDatabase);
        }
        let value_end = offset
            .checked_add(value_len as usize)
            .ok_or(PluginError::UnsupportedDatabase)?;
        let value = bytes
            .get(offset..value_end)
            .ok_or(PluginError::UnsupportedDatabase)?;
        offset = value_end;
        match key {
            b"$UUID" if kind == 0x42 && value.len() == 16 => uuid = Some(value),
            b"R" if kind == 0x05 && value.len() == 8 => {
                rounds = Some(u64::from_le_bytes(
                    value
                        .try_into()
                        .map_err(|_| PluginError::UnsupportedDatabase)?,
                ))
            }
            b"I" if kind == 0x05 && value.len() == 8 => {
                iterations = Some(u64::from_le_bytes(
                    value
                        .try_into()
                        .map_err(|_| PluginError::UnsupportedDatabase)?,
                ))
            }
            b"M" if kind == 0x05 && value.len() == 8 => {
                memory = Some(u64::from_le_bytes(
                    value
                        .try_into()
                        .map_err(|_| PluginError::UnsupportedDatabase)?,
                ))
            }
            b"P" if kind == 0x04 && value.len() == 4 => {
                parallelism = Some(u32::from_le_bytes(
                    value
                        .try_into()
                        .map_err(|_| PluginError::UnsupportedDatabase)?,
                ))
            }
            _ => {}
        }
    }
    if !ended {
        return Err(PluginError::UnsupportedDatabase);
    }
    match uuid {
        Some(value) if value == AES_KDF3 || value == AES_KDF4 => {
            if rounds.is_none_or(|v| v == 0 || v > MAX_AES_ROUNDS) {
                Err(PluginError::WorkFactor)
            } else {
                Ok(())
            }
        }
        Some(value) if value == ARGON2D || value == ARGON2ID => {
            if iterations.is_none_or(|v| v == 0 || v > MAX_ARGON_ITERATIONS)
                || memory.is_none_or(|v| !(8 * 1024..=MAX_ARGON_MEMORY).contains(&v))
                || parallelism.is_none_or(|v| v == 0 || v > MAX_ARGON_PARALLELISM)
            {
                Err(PluginError::WorkFactor)
            } else {
                Ok(())
            }
        }
        _ => Err(PluginError::UnsupportedDatabase),
    }
}

fn take_i32(bytes: &[u8], offset: &mut usize) -> Result<i32, PluginError> {
    let end = offset
        .checked_add(4)
        .ok_or(PluginError::UnsupportedDatabase)?;
    let value = i32::from_le_bytes(
        bytes
            .get(*offset..end)
            .ok_or(PluginError::UnsupportedDatabase)?
            .try_into()
            .map_err(|_| PluginError::UnsupportedDatabase)?,
    );
    *offset = end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_headers_pass_and_excessive_kdbx3_rounds_fail() {
        let mut v3 = include_bytes!("../tests/fixtures/kdbx3-password.kdbx").to_vec();
        assert_eq!(validate_header(&v3).unwrap(), "3.1");
        let mut offset = 12;
        loop {
            let id = v3[offset];
            let len = u16::from_le_bytes([v3[offset + 1], v3[offset + 2]]) as usize;
            offset += 3;
            if id == 6 {
                v3[offset..offset + 8].copy_from_slice(&(MAX_AES_ROUNDS + 1).to_le_bytes());
                break;
            }
            offset += len;
        }
        assert!(matches!(validate_header(&v3), Err(PluginError::WorkFactor)));
    }

    #[test]
    fn known_kdbx4_passes_and_unsupported_cipher_fails() {
        let mut v4 = include_bytes!("../tests/fixtures/kdbx4-password.kdbx").to_vec();
        assert_eq!(validate_header(&v4).unwrap(), "4.0");
        let mut offset = 12;
        loop {
            let id = v4[offset];
            let len = i32::from_le_bytes(v4[offset + 1..offset + 5].try_into().unwrap()) as usize;
            offset += 5;
            if id == 2 {
                v4[offset] = 0;
                break;
            }
            offset += len;
        }
        assert!(matches!(
            validate_header(&v4),
            Err(PluginError::UnsupportedDatabase)
        ));
    }
}
