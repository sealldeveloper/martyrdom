//! BorgBackup (`BORG_KEY` ASCII hex/msgpack keyfile & `[repository] key = ...` config repokey)
//! authenticated offline verifier.
//!
//! Derives KEK via bounded PBKDF2-HMAC-SHA256 (`iterations <= 2_000_000`), decrypts the
//! inner MessagePack blob in a zeroized buffer, verifies the HMAC-SHA256 or keyed BLAKE2b
//! digest in constant time, and reports verified metadata WITHOUT emitting raw key bytes.

use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde_json::{Map, json};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{BORG_MAX_ITERATIONS, CryptoError, ct_eq, hmac_sha256, pbkdf2_hmac_sha256_32};
use crate::msgpack::decode_exact;
use crate::output::ContainerReport;

type Aes256Ctr = Ctr128BE<Aes256>;

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

/// Process a standalone `BORG_KEY` keyfile (header `BORG_KEY [repo_id]\n<hex or base64 msgpack>`).
pub fn process_keyfile(
    raw_bytes: &[u8],
    password: Option<&str>,
    cancel: &AtomicBool,
) -> Result<Option<ContainerReport>, Error> {
    check_cancel(cancel)?;
    let Ok(text) = std::str::from_utf8(raw_bytes) else {
        return Ok(None);
    };
    let mut lines = text.lines();
    let Some(first_line) = lines.next() else {
        return Ok(None);
    };
    let trimmed_first = first_line.trim();
    let repo_id = if let Some(rest) = trimmed_first.strip_prefix("BORG_KEY") {
        let id = rest.trim();
        if id.is_empty() {
            None
        } else if id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(id.to_ascii_lowercase())
        } else {
            return Err(Error::Input);
        }
    } else {
        return Ok(None);
    };

    let compact: String = lines
        .flat_map(str::chars)
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(Error::Input);
    }

    // Standard Borg `KeyfileKey` encodes MessagePack as ASCII hex; accept base64 fallback.
    let msgpack_bytes = if compact.len() % 2 == 0 && compact.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex::decode(&compact).map_err(|_| Error::Input)?
    } else {
        B64.decode(&compact).map_err(|_| Error::Input)?
    };

    verify_borg_msgpack(&msgpack_bytes, repo_id, "keyfile", password, cancel).map(Some)
}

/// Process a BorgBackup repository `config` file (`[repository]` with `key = <base64>`).
/// Returns `Ok(None)` for unrelated `config` files.
pub fn process_config(
    raw_bytes: &[u8],
    password: Option<&str>,
    cancel: &AtomicBool,
) -> Result<Option<ContainerReport>, Error> {
    check_cancel(cancel)?;
    let Ok(text) = std::str::from_utf8(raw_bytes) else {
        return Ok(None);
    };

    let mut in_repo_section = false;
    let mut key_lines = String::new();
    let mut reading_key = false;
    let mut repo_id: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_repo_section = trimmed.eq_ignore_ascii_case("[repository]");
            reading_key = false;
            continue;
        }
        if !in_repo_section {
            continue;
        }
        if reading_key && (raw_line.starts_with(' ') || raw_line.starts_with('\t')) {
            key_lines.push_str(trimmed);
            continue;
        }
        reading_key = false;
        if let Some((k, v)) = trimmed.split_once('=') {
            let key_name = k.trim();
            let val = v.trim();
            if key_name.eq_ignore_ascii_case("key") {
                key_lines.clear();
                key_lines.push_str(val);
                reading_key = true;
            } else if key_name.eq_ignore_ascii_case("id")
                && !val.is_empty()
                && val.len() <= 128
                && val.bytes().all(|b| b.is_ascii_hexdigit())
            {
                repo_id = Some(val.to_ascii_lowercase());
            }
        }
    }

    if key_lines.is_empty() {
        return Ok(None);
    }

    let compact: String = key_lines
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let Ok(msgpack_bytes) = B64.decode(&compact) else {
        return Ok(None);
    };

    // Confirm outer structure is a Borg keyfile MessagePack map before treating it as Borg.
    let Ok(parsed) = decode_exact(&msgpack_bytes) else {
        return Ok(None);
    };
    let Some(map) = parsed.as_map() else {
        return Ok(None);
    };
    if !map.contains_key("algorithm") || !map.contains_key("salt") || !map.contains_key("data") {
        return Ok(None);
    }

    verify_borg_msgpack(&msgpack_bytes, repo_id, "repokey", password, cancel).map(Some)
}

fn verify_borg_msgpack(
    msgpack_bytes: &[u8],
    header_repo_id: Option<String>,
    key_storage: &'static str,
    password: Option<&str>,
    cancel: &AtomicBool,
) -> Result<ContainerReport, Error> {
    let parsed = decode_exact(msgpack_bytes).map_err(|_| Error::Input)?;
    let map = parsed.as_map().ok_or(Error::Input)?;

    let algorithm = map
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or(Error::Input)?
        .to_ascii_lowercase();
    let iterations_u64 = map
        .get("iterations")
        .and_then(|v| v.as_u64())
        .ok_or(Error::Input)?;
    if iterations_u64 == 0 || iterations_u64 > u64::from(BORG_MAX_ITERATIONS) {
        return Err(Error::Limit);
    }
    let iterations = iterations_u64 as u32;

    let salt = map
        .get("salt")
        .and_then(|v| v.as_bytes())
        .ok_or(Error::Input)?;
    let stored_hash = map
        .get("hash")
        .and_then(|v| v.as_bytes())
        .ok_or(Error::Input)?;
    let data = map
        .get("data")
        .and_then(|v| v.as_bytes())
        .ok_or(Error::Input)?;

    if salt.is_empty() || salt.len() > 128 || stored_hash.len() != 32 || data.is_empty() {
        return Err(Error::Input);
    }

    let is_sha256 = matches!(algorithm.as_str(), "sha256" | "pbkdf2-sha256");
    let is_blake2b = matches!(algorithm.as_str(), "blake2b" | "blake2b-256");
    if !is_sha256 && !is_blake2b {
        return Err(Error::Unsupported);
    }

    let kdf_summary = format!("PBKDF2-HMAC-SHA256 ({iterations} iterations, mac={algorithm})");
    let mut extra = Map::new();
    extra.insert("key_storage".into(), json!(key_storage));
    extra.insert("algorithm".into(), json!(algorithm));
    extra.insert("iterations".into(), json!(iterations));
    extra.insert("emits_raw_key_material".into(), json!(false));
    if let Some(ref rid) = header_repo_id {
        extra.insert("repository_id".into(), json!(rid));
    }

    let Some(pw) = password else {
        return Ok(ContainerReport {
            container_format: "borg_key",
            decryption_status: "locked",
            kdf_summary,
            member_names: Vec::new(),
            extracted_count: 0,
            creator_tool: Some("borgbackup".into()),
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        });
    };

    let kek = pbkdf2_hmac_sha256_32(pw.as_bytes(), salt, iterations, cancel).map_err(|e| {
        match e {
            CryptoError::Cancelled => Error::Cancelled,
            CryptoError::InvalidParams => Error::Limit,
            CryptoError::AuthenticationFailed => Error::Input,
        }
    })?;

    // Decrypt inner blob via AES-256-CTR with zero 16-byte initial counter (Borg 1.x KeyBase).
    let mut plaintext = Zeroizing::new(data.to_vec());
    let zero_iv = [0u8; 16];
    let mut cipher = Aes256Ctr::new_from_slices(&*kek, &zero_iv).map_err(|_| Error::Input)?;
    cipher.apply_keystream(&mut plaintext);

    // Verify digest in constant time (HMAC-SHA256 or keyed BLAKE2b-256 over plaintext).
    let verified = if is_sha256 {
        let computed = hmac_sha256(&*kek, &plaintext);
        ct_eq(&computed, stored_hash)
    } else {
        let computed = blake2b_simd::Params::new()
            .hash_length(32)
            .key(&*kek)
            .hash(&plaintext);
        ct_eq(computed.as_bytes(), stored_hash)
    };

    if !verified {
        return Ok(ContainerReport {
            container_format: "borg_key",
            decryption_status: "wrong_password",
            kdf_summary,
            member_names: Vec::new(),
            extracted_count: 0,
            creator_tool: Some("borgbackup".into()),
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        });
    }

    // Confirm inner payload is a valid MessagePack map and optionally read non-secret repository_id.
    let inner = decode_exact(&plaintext).map_err(|_| Error::Authentication)?;
    let inner_map = inner.as_map().ok_or(Error::Authentication)?;
    if header_repo_id.is_none()
        && let Some(rid_bytes) = inner_map.get("repository_id").and_then(|v| v.as_bytes())
        && !rid_bytes.is_empty()
        && rid_bytes.len() <= 64
    {
        extra.insert("repository_id".into(), json!(hex::encode(rid_bytes)));
    }
    drop(inner);
    drop(plaintext);

    Ok(ContainerReport {
        container_format: "borg_key",
        decryption_status: "decrypted",
        kdf_summary,
        member_names: Vec::new(),
        extracted_count: 0,
        creator_tool: Some("borgbackup".into()),
        hostname: None,
        username: None,
        created_at: None,
        extra_attributes: extra,
        derived_files: Vec::new(),
    })
}
