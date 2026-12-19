//! Exodus Desktop SECO binary container (`seed.seco`, `*.seco`) parser and authenticated decryptor.

use std::{io::Read, sync::atomic::AtomicBool};

use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{
    crypto::{CryptoError, aes_256_gcm_decrypt, scrypt, validate_scrypt_params},
    model::{WalletRecoveryOutcome, Warning, push_unique_bounded},
};

pub const SECO_MAGIC: &[u8; 4] = b"SECO";
pub const SECO_HEADER_LEN: usize = 224;
pub const SECO_CHECKSUM_LEN: usize = 32;
pub const SECO_METADATA_OFFSET: usize = SECO_HEADER_LEN + SECO_CHECKSUM_LEN; // 256
pub const SECO_METADATA_LEN: usize = 256;
pub const SECO_PAYLOAD_LEN_OFFSET: usize = SECO_METADATA_OFFSET + SECO_METADATA_LEN; // 512
pub const SECO_PAYLOAD_OFFSET: usize = SECO_PAYLOAD_LEN_OFFSET + 4; // 516
const MAX_GZIP_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ADDRESSES: usize = 512;
const MAX_XPUBS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecoParseError {
    NotSeco,
    Malformed(&'static str),
    Cancelled,
}

struct ParsedSeco<'a> {
    app_name: Option<String>,
    app_version: Option<String>,
    salt: [u8; 32],
    scrypt_n: usize,
    scrypt_r: usize,
    scrypt_p: usize,
    cipher: String,
    blob_key_iv: [u8; 12],
    blob_key_tag: [u8; 16],
    wrapped_blob_key: [u8; 32],
    blob_iv: [u8; 12],
    blob_tag: [u8; 16],
    payload: &'a [u8],
}

/// Quick magic check for Exodus SECO containers.
pub fn is_seco_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[0..4] == SECO_MAGIC
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_header_string(header: &[u8], cursor: &mut usize) -> Option<String> {
    let len = read_u32_be(header, *cursor)? as usize;
    *cursor += 4;
    if len == 0 {
        return Some(String::new());
    }
    if len > 200 || *cursor + len > header.len() {
        return None;
    }
    let slice = &header[*cursor..*cursor + len];
    *cursor += len;
    let s = std::str::from_utf8(slice).ok()?;
    if s.chars().any(char::is_control) {
        return None;
    }
    Some(s.to_owned())
}

fn parse_app_metadata(header: &[u8]) -> (Option<String>, Option<String>) {
    let mut cursor = 8usize;
    let first = match read_header_string(header, &mut cursor) {
        Some(s) => s,
        None => return (None, None),
    };
    let second = read_header_string(header, &mut cursor).filter(|s| !s.is_empty());
    let third = read_header_string(header, &mut cursor).filter(|s| !s.is_empty());

    if first.is_empty() {
        // Empty versionTag followed by appName and appVersion
        (second, third)
    } else if third.is_some() || first.starts_with("seco-") {
        // Explicit versionTag followed by appName and appVersion
        (second, third)
    } else {
        // Direct appName + appVersion
        (Some(first), second)
    }
}

fn parse_seco(bytes: &[u8]) -> Result<ParsedSeco<'_>, SecoParseError> {
    if bytes.len() < 8 || &bytes[0..4] != SECO_MAGIC {
        return Err(SecoParseError::NotSeco);
    }
    let version = read_u32_be(bytes, 4).ok_or(SecoParseError::Malformed("truncated SECO header"))?;
    if version != 0 {
        return Err(SecoParseError::Malformed("unsupported SECO container version"));
    }
    if bytes.len() < SECO_PAYLOAD_OFFSET {
        return Err(SecoParseError::Malformed("truncated SECO metadata header"));
    }

    let (app_name, app_version) = parse_app_metadata(&bytes[0..SECO_HEADER_LEN]);

    let meta = &bytes[SECO_METADATA_OFFSET..SECO_METADATA_OFFSET + SECO_METADATA_LEN];
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&meta[0..32]);

    let scrypt_n = read_u32_be(meta, 32)
        .ok_or(SecoParseError::Malformed("missing scrypt N"))? as usize;
    let scrypt_r = read_u32_be(meta, 36)
        .ok_or(SecoParseError::Malformed("missing scrypt r"))? as usize;
    let scrypt_p = read_u32_be(meta, 40)
        .ok_or(SecoParseError::Malformed("missing scrypt p"))? as usize;

    let cipher_raw = &meta[44..76];
    let cipher_end = cipher_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(cipher_raw.len());
    let cipher = std::str::from_utf8(&cipher_raw[..cipher_end])
        .map_err(|_| SecoParseError::Malformed("non-UTF-8 SECO cipher field"))?
        .trim()
        .to_owned();
    if !cipher.eq_ignore_ascii_case("aes-256-gcm") {
        return Err(SecoParseError::Malformed("unsupported SECO cipher"));
    }

    let mut blob_key_iv = [0u8; 12];
    blob_key_iv.copy_from_slice(&meta[76..88]);
    let mut blob_key_tag = [0u8; 16];
    blob_key_tag.copy_from_slice(&meta[88..104]);
    let mut wrapped_blob_key = [0u8; 32];
    wrapped_blob_key.copy_from_slice(&meta[104..136]);
    let mut blob_iv = [0u8; 12];
    blob_iv.copy_from_slice(&meta[136..148]);
    let mut blob_tag = [0u8; 16];
    blob_tag.copy_from_slice(&meta[148..164]);

    let payload_len = read_u32_be(bytes, SECO_PAYLOAD_LEN_OFFSET)
        .ok_or(SecoParseError::Malformed("missing SECO payload length"))? as usize;
    if payload_len == 0 {
        return Err(SecoParseError::Malformed("empty SECO payload"));
    }
    let payload_end = SECO_PAYLOAD_OFFSET
        .checked_add(payload_len)
        .ok_or(SecoParseError::Malformed("SECO payload length overflow"))?;
    if payload_end > bytes.len() {
        return Err(SecoParseError::Malformed("truncated SECO encrypted payload"));
    }
    let payload = &bytes[SECO_PAYLOAD_OFFSET..payload_end];

    Ok(ParsedSeco {
        app_name,
        app_version,
        salt,
        scrypt_n,
        scrypt_r,
        scrypt_p,
        cipher,
        blob_key_iv,
        blob_key_tag,
        wrapped_blob_key,
        blob_iv,
        blob_tag,
        payload,
    })
}

fn gunzip_bounded(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecoParseError> {
    let mut decoder = GzDecoder::new(data).take(MAX_GZIP_OUTPUT_BYTES + 1);
    let mut out = Zeroizing::new(Vec::new());
    decoder
        .read_to_end(&mut out)
        .map_err(|_| SecoParseError::Malformed("invalid gzip stream inside SECO payload"))?;
    if out.len() as u64 > MAX_GZIP_OUTPUT_BYTES {
        return Err(SecoParseError::Malformed(
            "decompressed SECO payload exceeded size limit",
        ));
    }
    Ok(out)
}

fn unwrap_shrink_and_gzip(raw: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, SecoParseError> {
    // 1. Direct gzip payload
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        return gunzip_bounded(&raw);
    }

    // 2. Exodus `shrink-ray` framing: 4-byte BE inner length + inner payload + random padding
    if raw.len() >= 6 {
        let inner_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if inner_len > 0 && 4usize.saturating_add(inner_len) <= raw.len() {
            let inner = &raw[4..4 + inner_len];
            if inner.len() >= 2 && inner[0] == 0x1f && inner[1] == 0x8b {
                return gunzip_bounded(inner);
            }
            if inner.first() == Some(&b'{') && serde_json::from_slice::<Value>(inner).is_ok() {
                return Ok(Zeroizing::new(inner.to_vec()));
            }
        }
    }

    Ok(raw)
}

struct ExtractedSecoSecrets {
    wallet_id: Option<String>,
    seed_phrase: Option<Zeroizing<String>>,
    entropy_hex: Option<Zeroizing<String>>,
    private_key: Option<Zeroizing<String>>,
    addresses: Vec<String>,
    xpubs: Vec<String>,
}

fn extract_seco_payload_secrets(payload: &[u8]) -> ExtractedSecoSecrets {
    let mut out = ExtractedSecoSecrets {
        wallet_id: None,
        seed_phrase: None,
        entropy_hex: None,
        private_key: None,
        addresses: Vec::new(),
        xpubs: Vec::new(),
    };

    if let Ok(val) = serde_json::from_slice::<Value>(payload) {
        if let Some(obj) = val.as_object() {
            for key in ["mnemonic", "seedPhrase", "seed_phrase", "seed", "phrase"] {
                if let Some(s) = obj.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    out.seed_phrase = Some(Zeroizing::new(s.to_owned()));
                    break;
                }
            }
            if let Some(ent_val) = obj.get("entropy") {
                match ent_val {
                    Value::String(s) if !s.is_empty() => {
                        out.entropy_hex = Some(Zeroizing::new(s.clone()));
                    }
                    Value::Object(buf_obj) => {
                        // Node.js Buffer JSON representation: {"type":"Buffer","data":[...]}
                        if let Some(arr) = buf_obj.get("data").and_then(Value::as_array) {
                            let bytes: Option<Vec<u8>> = arr
                                .iter()
                                .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                                .collect();
                            if let Some(b) = bytes.filter(|b| !b.is_empty() && b.len() <= 128) {
                                out.entropy_hex = Some(Zeroizing::new(hex::encode(b)));
                            }
                        }
                    }
                    Value::Array(arr) => {
                        let bytes: Option<Vec<u8>> = arr
                            .iter()
                            .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                            .collect();
                        if let Some(b) = bytes.filter(|b| !b.is_empty() && b.len() <= 128) {
                            out.entropy_hex = Some(Zeroizing::new(hex::encode(b)));
                        }
                    }
                    _ => {}
                }
            }
            for key in ["privateKey", "private_key", "masterPrivateKey"] {
                if let Some(s) = obj.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    out.private_key = Some(Zeroizing::new(s.to_owned()));
                    break;
                }
            }
            for key in ["walletId", "wallet_id", "id", "exodusId"] {
                if let Some(s) = obj
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
                {
                    out.wallet_id = Some(s.to_owned());
                    break;
                }
            }
            if let Some(arr) = obj.get("addresses").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_unique_bounded(&mut out.addresses, s.to_owned(), MAX_ADDRESSES);
                    }
                }
            }
            if let Some(arr) = obj.get("xpubs").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_unique_bounded(&mut out.xpubs, s.to_owned(), MAX_XPUBS);
                    }
                }
            }
        }
        return out;
    }

    // Plain UTF-8 mnemonic or raw entropy fallback
    if let Ok(text) = std::str::from_utf8(payload) {
        let trimmed = text.trim();
        if !trimmed.is_empty() && trimmed.chars().all(|c| !c.is_control() || c == ' ') {
            out.seed_phrase = Some(Zeroizing::new(trimmed.to_owned()));
            return out;
        }
    }

    // Raw binary entropy (typical BIP-39 16..64 bytes)
    if (16..=64).contains(&payload.len()) {
        out.entropy_hex = Some(Zeroizing::new(hex::encode(payload)));
    }
    out
}

/// Analyze and optionally decrypt an Exodus Desktop SECO container (`seed.seco`).
pub fn recover_exodus_seco(
    bytes: &[u8],
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, SecoParseError> {
    let parsed = parse_seco(bytes)?;
    let kdf_summary = format!(
        "scrypt(N={},r={},p={})+{}",
        parsed.scrypt_n, parsed.scrypt_r, parsed.scrypt_p, parsed.cipher
    );

    let mut extra_metadata = Map::new();
    extra_metadata.insert(
        "app_name".into(),
        parsed
            .app_name
            .as_ref()
            .map_or(Value::Null, |v| json!(v)),
    );
    extra_metadata.insert(
        "app_version".into(),
        parsed
            .app_version
            .as_ref()
            .map_or(Value::Null, |v| json!(v)),
    );
    extra_metadata.insert("cipher".into(), json!(parsed.cipher));

    let mut warnings = Vec::new();
    if validate_scrypt_params(parsed.scrypt_n, parsed.scrypt_r, parsed.scrypt_p).is_err() {
        warnings.push(Warning {
            code: "KDF_PARAMS_OUT_OF_BOUNDS".into(),
            message: "Exodus SECO scrypt parameters exceed offline safety bounds".into(),
        });
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Exodus",
            decryption_status: "locked",
            operation: "offline Exodus SECO container inspection (KDF parameters out of bounds)",
            wallet_id: None,
            addresses: Vec::new(),
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    }

    let Some(pass) = password else {
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Exodus",
            decryption_status: "locked",
            operation: "offline Exodus SECO container metadata extraction (password required)",
            wallet_id: None,
            addresses: Vec::new(),
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    };

    let mut kek = Zeroizing::new([0u8; 32]);
    match scrypt(
        pass.as_bytes(),
        &parsed.salt,
        parsed.scrypt_n,
        parsed.scrypt_r,
        parsed.scrypt_p,
        &mut *kek,
        Some(cancelled),
    ) {
        Ok(()) => {}
        Err(CryptoError::Cancelled) => return Err(SecoParseError::Cancelled),
        Err(err) => {
            warnings.push(Warning {
                code: "KDF_ERROR".into(),
                message: err.safe_summary().into(),
            });
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Exodus",
                decryption_status: "wrong_password",
                operation: "offline Exodus SECO container decryption failed",
                wallet_id: None,
                addresses: Vec::new(),
                xpubs: Vec::new(),
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: 1,
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: 1,
            });
        }
    }

    // Step 1: Unwrap 32-byte blob key via AES-256-GCM
    let unwrapped_key_vec = match aes_256_gcm_decrypt(
        &kek,
        &parsed.blob_key_iv,
        &parsed.wrapped_blob_key,
        &parsed.blob_key_tag,
    ) {
        Ok(k) => k,
        Err(_) => {
            warnings.push(Warning {
                code: "AEAD_AUTH_FAILED".into(),
                message: "Exodus SECO blob key AES-256-GCM authentication failed".into(),
            });
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Exodus",
                decryption_status: "wrong_password",
                operation: "offline Exodus SECO container inspection (blob key authentication failed)",
                wallet_id: None,
                addresses: Vec::new(),
                xpubs: Vec::new(),
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: 1,
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: 1,
            });
        }
    };

    let mut blob_key = Zeroizing::new([0u8; 32]);
    if unwrapped_key_vec.len() != 32 {
        return Err(SecoParseError::Malformed("unwrapped SECO blob key was not 32 bytes"));
    }
    blob_key.copy_from_slice(&unwrapped_key_vec);

    // Step 2: Decrypt inner payload via AES-256-GCM
    let raw_payload = match aes_256_gcm_decrypt(
        &blob_key,
        &parsed.blob_iv,
        parsed.payload,
        &parsed.blob_tag,
    ) {
        Ok(pt) => pt,
        Err(_) => {
            warnings.push(Warning {
                code: "PAYLOAD_AUTH_FAILED".into(),
                message: "Exodus SECO inner payload AES-256-GCM authentication failed".into(),
            });
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Exodus",
                decryption_status: "wrong_password",
                operation: "offline Exodus SECO container inspection (payload authentication failed)",
                wallet_id: None,
                addresses: Vec::new(),
                xpubs: Vec::new(),
                seed_phrase: None,
                private_key: None,
                master_key_hex: None,
                entropy_hex: None,
                encrypted_key_count: 1,
                kdf_summary: Some(kdf_summary),
                extra_metadata,
                warnings,
                records_seen: 1,
            });
        }
    };

    let decoded_payload = unwrap_shrink_and_gzip(raw_payload)?;
    let extracted = extract_seco_payload_secrets(&decoded_payload);

    Ok(WalletRecoveryOutcome {
        wallet_app: "Exodus",
        decryption_status: "decrypted",
        operation: "authenticated offline Exodus SECO container decryption",
        wallet_id: extracted.wallet_id,
        addresses: extracted.addresses,
        xpubs: extracted.xpubs,
        seed_phrase: extracted.seed_phrase,
        private_key: extracted.private_key,
        master_key_hex: None,
        entropy_hex: extracted.entropy_hex,
        encrypted_key_count: 1,
        kdf_summary: Some(kdf_summary),
        extra_metadata,
        warnings,
        records_seen: 1,
    })
}
