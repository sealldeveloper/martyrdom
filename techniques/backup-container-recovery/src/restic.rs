//! Restic encrypted keyfile (`**/keys/*` JSON with `kdf: "scrypt"`) verifier.
//!
//! Verifies Poly1305-AES MAC in constant time and decrypts the master key JSON
//! only to confirm structural authenticity, immediately zeroizing the decrypted
//! material and NEVER emitting raw master key bytes.

use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{CryptoError, ct_eq, poly1305_aes_mac, scrypt_derive};
use crate::output::ContainerReport;

type Aes256Ctr = Ctr128BE<Aes256>;

#[derive(Deserialize)]
struct ResticKeyJson {
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    kdf: String,
    #[serde(rename = "N")]
    n: u64,
    r: u32,
    p: u32,
    salt: String,
    data: String,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

fn sanitize_meta(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(
                trimmed
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(256)
                    .collect(),
            )
        }
    })
}

/// Attempt to parse and verify a Restic JSON keyfile.
/// Returns `Ok(None)` if the JSON does not look like a Restic scrypt keyfile.
pub fn process(
    raw_bytes: &[u8],
    password: Option<&str>,
    cancel: &AtomicBool,
) -> Result<Option<ContainerReport>, Error> {
    check_cancel(cancel)?;
    let Ok(parsed) = serde_json::from_slice::<ResticKeyJson>(raw_bytes) else {
        return Ok(None);
    };
    if parsed.kdf != "scrypt" {
        return Ok(None);
    }

    // Validate scrypt bounds strictly.
    if parsed.n < 2
        || !parsed.n.is_power_of_two()
        || parsed.n > (1u64 << 20)
        || parsed.r == 0
        || parsed.r > 32
        || parsed.p == 0
        || parsed.p > 16
    {
        return Err(Error::Limit);
    }

    let salt = B64.decode(parsed.salt.trim()).map_err(|_| Error::Input)?;
    let data = B64.decode(parsed.data.trim()).map_err(|_| Error::Input)?;
    // Data = 16B IV + ciphertext (>= 2 bytes JSON) + 16B Poly1305-AES MAC
    if salt.is_empty() || salt.len() > 256 || data.len() < 34 {
        return Err(Error::Input);
    }

    let kdf_summary = format!("scrypt (N={}, r={}, p={})", parsed.n, parsed.r, parsed.p);
    let hostname = sanitize_meta(parsed.hostname);
    let username = sanitize_meta(parsed.username);
    let created_at = sanitize_meta(parsed.created);

    let mut extra = Map::new();
    extra.insert("scrypt_n".into(), json!(parsed.n));
    extra.insert("scrypt_r".into(), json!(parsed.r));
    extra.insert("scrypt_p".into(), json!(parsed.p));
    extra.insert("emits_raw_key_material".into(), json!(false));

    let Some(pw) = password else {
        return Ok(Some(ContainerReport {
            container_format: "restic_key",
            decryption_status: "locked",
            kdf_summary,
            member_names: Vec::new(),
            extracted_count: 0,
            creator_tool: Some("restic".into()),
            hostname,
            username,
            created_at,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    };

    let dk = scrypt_derive(
        pw.as_bytes(),
        &salt,
        parsed.n as usize,
        parsed.r as usize,
        parsed.p as usize,
        64,
        cancel,
    )
    .map_err(|e| match e {
        CryptoError::Cancelled => Error::Cancelled,
        CryptoError::InvalidParams => Error::Limit,
        CryptoError::AuthenticationFailed => Error::Input,
    })?;

    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_k = Zeroizing::new([0u8; 16]);
    let mut mac_r = Zeroizing::new([0u8; 16]);
    enc_key.copy_from_slice(&dk[..32]);
    mac_k.copy_from_slice(&dk[32..48]);
    mac_r.copy_from_slice(&dk[48..64]);

    let iv: [u8; 16] = data[..16].try_into().map_err(|_| Error::Input)?;
    let ct = &data[16..data.len() - 16];
    let stored_tag = &data[data.len() - 16..];

    let expected_tag = poly1305_aes_mac(&mac_k, &mac_r, &iv, ct);
    if !ct_eq(&expected_tag, stored_tag) {
        return Ok(Some(ContainerReport {
            container_format: "restic_key",
            decryption_status: "wrong_password",
            kdf_summary,
            member_names: Vec::new(),
            extracted_count: 0,
            creator_tool: Some("restic".into()),
            hostname,
            username,
            created_at,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    }

    // Decrypt master key JSON in a Zeroizing buffer to validate structure, then discard immediately.
    let mut plaintext = Zeroizing::new(ct.to_vec());
    let mut cipher = Aes256Ctr::new_from_slices(&*enc_key, &iv).map_err(|_| Error::Input)?;
    cipher.apply_keystream(&mut plaintext);

    let valid_structure = serde_json::from_slice::<Value>(&plaintext)
        .ok()
        .and_then(|v| {
            let obj = v.as_object()?;
            let has_encrypt = obj.get("encrypt").and_then(Value::as_str).is_some();
            let mac_obj = obj.get("mac").and_then(Value::as_object)?;
            let has_k = mac_obj.get("k").and_then(Value::as_str).is_some();
            let has_r = mac_obj.get("r").and_then(Value::as_str).is_some();
            Some(has_encrypt && has_k && has_r)
        })
        .unwrap_or(false);
    drop(plaintext);

    if !valid_structure {
        return Err(Error::Authentication);
    }

    Ok(Some(ContainerReport {
        container_format: "restic_key",
        decryption_status: "decrypted",
        kdf_summary,
        member_names: Vec::new(),
        extracted_count: 0,
        creator_tool: Some("restic".into()),
        hostname,
        username,
        created_at,
        extra_attributes: extra,
        derived_files: Vec::new(),
    }))
}
