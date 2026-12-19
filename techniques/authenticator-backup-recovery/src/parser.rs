//! Format detection, authenticated decryption, and structured parsing for:
//! - Aegis Authenticator (`aegis-backup-*.json`)
//! - 2FAS (`*.2fas`)
//! - andOTP (`*.json.aes` v2/v1 and plaintext JSON)
//! - Ente Auth (Argon2id + XSalsa20-Poly1305 / XChaCha20-Poly1305 JSON and plaintext `otpauth://`)
//! - Google Authenticator (`otpauth-migration://offline?data=...` protobuf wire parser)

use crate::crypto::{
    CryptoError, MAX_PBKDF2_ITERATIONS, aes_256_gcm_decrypt_combined, aes_256_gcm_decrypt_detached,
    argon2id_derive_key, crypto_secretbox_open, encode_base32_nopad, pbkdf2_sha1_key,
    pbkdf2_sha256_key, scrypt_derive, validate_argon2_params, validate_scrypt_params,
    xchacha20_poly1305_decrypt,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

/// Default PBKDF2 iteration count used by 2FAS encrypted backups.
pub const TWOFAS_PBKDF2_ITERATIONS: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppKind {
    Aegis,
    TwoFas,
    AndOtp,
    EnteAuth,
    GoogleAuthenticator,
}

impl AppKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aegis => "Aegis",
            Self::TwoFas => "2FAS",
            Self::AndOtp => "andOTP",
            Self::EnteAuth => "Ente Auth",
            Self::GoogleAuthenticator => "Google Authenticator",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptionStatus {
    Decrypted,
    Plaintext,
    Locked,
    WrongPassword,
}

impl DecryptionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decrypted => "decrypted",
            Self::Plaintext => "plaintext",
            Self::Locked => "locked",
            Self::WrongPassword => "wrong_password",
        }
    }
}

pub struct TotpEntry {
    pub app: AppKind,
    pub decryption_status: DecryptionStatus,
    pub otp_type: String,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub secret: Zeroizing<String>,
    pub algorithm: Option<String>,
    pub digits: Option<u32>,
    pub period: Option<u32>,
    pub counter: Option<u64>,
    pub note: Option<String>,
    pub kdf_summary: Option<String>,
}

pub enum RecoveryOutcome {
    Entries {
        app: AppKind,
        decryption_status: DecryptionStatus,
        entries: Vec<TotpEntry>,
        operation: &'static str,
    },
    Locked {
        app: AppKind,
        kdf_summary: String,
        operation: &'static str,
    },
    WrongPassword {
        app: AppKind,
        kdf_summary: String,
        operation: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Malformed,
    WorkFactorLimit,
    RecordLimit,
    Cancelled,
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), ParseError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(ParseError::Cancelled)
    } else {
        Ok(())
    }
}

/// Auto-detect backup format and parse or decrypt offline.
pub fn process_backup(
    raw_bytes: &[u8],
    source_path: &str,
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    check_cancelled(cancelled)?;
    if raw_bytes.is_empty() {
        return Err(ParseError::Malformed);
    }

    let bytes = raw_bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw_bytes);
    let lower_path = source_path.to_ascii_lowercase();

    // Try UTF-8 structured JSON or URI exports first.
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if trimmed.starts_with('{') {
            if let Ok(json) = serde_json::from_str::<Value>(trimmed)
                && let Some(obj) = json.as_object()
            {
                if obj.contains_key("header") && obj.contains_key("db") {
                    return process_aegis(obj, password, max_records, cancelled);
                }
                if obj.contains_key("kdfParams") && obj.contains_key("encryptedData") {
                    return process_ente_encrypted(obj, password, max_records, cancelled);
                }
                if obj.contains_key("servicesEncrypted")
                    || (obj.contains_key("services")
                        && (obj.contains_key("schemaVersion")
                            || obj.contains_key("appOrigin")
                            || obj.contains_key("appVersionCode")
                            || obj.contains_key("groups")
                            || lower_path.ends_with(".2fas")))
                {
                    return process_2fas(obj, password, max_records, cancelled);
                }
            }
            return Err(ParseError::Malformed);
        }

        if trimmed.starts_with('[') {
            if let Ok(json) = serde_json::from_str::<Value>(trimmed)
                && let Some(arr) = json.as_array()
            {
                let entries = parse_andotp_entries(
                    arr,
                    DecryptionStatus::Plaintext,
                    None,
                    max_records,
                    cancelled,
                )?;
                return Ok(RecoveryOutcome::Entries {
                    app: AppKind::AndOtp,
                    decryption_status: DecryptionStatus::Plaintext,
                    entries,
                    operation: "offline andOTP plaintext backup parsing",
                });
            }
            return Err(ParseError::Malformed);
        }

        // Plaintext URI list (Ente Auth `otpauth://` and/or Google Authenticator `otpauth-migration://`).
        if contains_otp_uri(trimmed) {
            return parse_uri_document(
                trimmed,
                DecryptionStatus::Plaintext,
                None,
                max_records,
                cancelled,
            );
        }
    }

    // Binary encrypted andOTP (`.json.aes`).
    if lower_path.ends_with(".json.aes") || (password.is_some() && raw_bytes.len() >= 28) {
        return process_andotp_encrypted(raw_bytes, password, max_records, cancelled);
    }

    Err(ParseError::Malformed)
}

fn contains_otp_uri(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        let lower = t.to_ascii_lowercase();
        lower.starts_with("otpauth://") || lower.starts_with("otpauth-migration://")
    })
}

// ---------------------------------------------------------------------------
// Aegis Authenticator
// ---------------------------------------------------------------------------

fn process_aegis(
    root: &serde_json::Map<String, Value>,
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    check_cancelled(cancelled)?;
    let header = root
        .get("header")
        .and_then(Value::as_object)
        .ok_or(ParseError::Malformed)?;
    let db = root.get("db").ok_or(ParseError::Malformed)?;

    // Plaintext Aegis vault (`header.slots` is null/absent and `db` is a JSON object).
    let slots_val = header.get("slots");
    if slots_val.is_none() || slots_val.is_some_and(Value::is_null) {
        let db_obj = db.as_object().ok_or(ParseError::Malformed)?;
        let entries = parse_aegis_db_entries(
            db_obj,
            DecryptionStatus::Plaintext,
            None,
            max_records,
            cancelled,
        )?;
        return Ok(RecoveryOutcome::Entries {
            app: AppKind::Aegis,
            decryption_status: DecryptionStatus::Plaintext,
            entries,
            operation: "offline Aegis plaintext backup parsing",
        });
    }

    // Encrypted Aegis vault.
    let slots = slots_val
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    let db_b64 = db.as_str().ok_or(ParseError::Malformed)?;
    let db_ct = decode_base64_flexible(db_b64)?;
    let db_params = header
        .get("params")
        .and_then(Value::as_object)
        .ok_or(ParseError::Malformed)?;
    let db_nonce = decode_hex_field(db_params, "nonce", Some(12))?;
    let db_tag = decode_hex_field(db_params, "tag", Some(16))?;

    let mut password_slots = Vec::new();
    for slot in slots {
        if let Some(obj) = slot.as_object()
            && obj.get("type").and_then(Value::as_u64) == Some(1)
        {
            password_slots.push(obj);
        }
    }

    let kdf_summary = summarize_aegis_kdf(slots.len(), &password_slots);

    let Some(pw) = password else {
        return Ok(RecoveryOutcome::Locked {
            app: AppKind::Aegis,
            kdf_summary,
            operation: "offline Aegis backup inspection (encrypted, password required)",
        });
    };

    if password_slots.is_empty() {
        return Ok(RecoveryOutcome::WrongPassword {
            app: AppKind::Aegis,
            kdf_summary,
            operation: "offline Aegis backup decryption failed (no password slot)",
        });
    }

    let mut unwrapped_master: Option<Zeroizing<Vec<u8>>> = None;
    for slot in &password_slots {
        check_cancelled(cancelled)?;
        let n = slot
            .get("n")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ParseError::Malformed)?;
        let r = slot
            .get("r")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ParseError::Malformed)?;
        let p = slot
            .get("p")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ParseError::Malformed)?;

        validate_scrypt_params(n, r, p).map_err(map_crypto_err)?;

        let salt = decode_hex_field(slot, "salt", None)?;
        if salt.is_empty() || salt.len() > 256 {
            return Err(ParseError::Malformed);
        }
        let wrapped_key = decode_hex_field(slot, "key", None)?;
        let key_params = slot
            .get("key_params")
            .and_then(Value::as_object)
            .ok_or(ParseError::Malformed)?;
        let key_nonce = decode_hex_field(key_params, "nonce", Some(12))?;
        let key_tag = decode_hex_field(key_params, "tag", Some(16))?;

        let mut slot_key = Zeroizing::new([0u8; 32]);
        scrypt_derive(pw.as_bytes(), &salt, n, r, p, &mut *slot_key, cancelled)
            .map_err(map_crypto_err)?;

        if let Ok(master_key) =
            aes_256_gcm_decrypt_detached(&slot_key, &key_nonce, &wrapped_key, &key_tag)
            && master_key.len() == 32
        {
            unwrapped_master = Some(master_key);
            break;
        }
    }

    let Some(master_key_vec) = unwrapped_master else {
        return Ok(RecoveryOutcome::WrongPassword {
            app: AppKind::Aegis,
            kdf_summary,
            operation: "offline Aegis backup decryption failed",
        });
    };

    let mut master_key = Zeroizing::new([0u8; 32]);
    master_key.copy_from_slice(&master_key_vec);

    let plaintext = match aes_256_gcm_decrypt_detached(&master_key, &db_nonce, &db_ct, &db_tag) {
        Ok(pt) => pt,
        Err(_) => {
            return Ok(RecoveryOutcome::WrongPassword {
                app: AppKind::Aegis,
                kdf_summary,
                operation: "offline Aegis backup decryption failed",
            });
        }
    };

    check_cancelled(cancelled)?;
    let db_json: Value = serde_json::from_slice(&plaintext).map_err(|_| ParseError::Malformed)?;
    let db_obj = db_json.as_object().ok_or(ParseError::Malformed)?;
    let entries = parse_aegis_db_entries(
        db_obj,
        DecryptionStatus::Decrypted,
        Some(kdf_summary),
        max_records,
        cancelled,
    )?;

    Ok(RecoveryOutcome::Entries {
        app: AppKind::Aegis,
        decryption_status: DecryptionStatus::Decrypted,
        entries,
        operation: "authenticated offline Aegis backup decryption and TOTP recovery",
    })
}

fn summarize_aegis_kdf(
    total_slots: usize,
    password_slots: &[&serde_json::Map<String, Value>],
) -> String {
    if let Some(first) = password_slots.first() {
        let n = first.get("n").and_then(Value::as_u64).unwrap_or(0);
        let r = first.get("r").and_then(Value::as_u64).unwrap_or(0);
        let p = first.get("p").and_then(Value::as_u64).unwrap_or(0);
        format!(
            "scrypt(n={n}, r={r}, p={p}); cipher=aes-256-gcm; slots={total_slots} (password_slots={})",
            password_slots.len()
        )
    } else {
        format!(
            "no password slot; cipher=aes-256-gcm; slots={total_slots} (password_slots=0)"
        )
    }
}

fn parse_aegis_db_entries(
    db_obj: &serde_json::Map<String, Value>,
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<TotpEntry>, ParseError> {
    let arr = db_obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    if arr.len() > max_records {
        return Err(ParseError::RecordLimit);
    }

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        check_cancelled(cancelled)?;
        let obj = item.as_object().ok_or(ParseError::Malformed)?;
        let info = obj
            .get("info")
            .and_then(Value::as_object)
            .ok_or(ParseError::Malformed)?;
        let secret_raw = info
            .get("secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ParseError::Malformed)?;

        let otp_type = normalize_otp_type(obj.get("type").and_then(Value::as_str).unwrap_or("totp"));
        let issuer = non_empty_str(obj.get("issuer"));
        let account_name = non_empty_str(obj.get("name"));
        let note = non_empty_str(obj.get("note"));
        let algorithm = Some(
            info.get("algo")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "SHA1".to_owned()),
        );
        let digits = info
            .get("digits")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| Some(default_digits(&otp_type)));
        let period = if otp_type == "hotp" {
            None
        } else {
            info.get("period")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .or(Some(30))
        };
        let counter = if otp_type == "hotp" {
            info.get("counter").and_then(Value::as_u64).or(Some(0))
        } else {
            info.get("counter").and_then(Value::as_u64)
        };

        out.push(TotpEntry {
            app: AppKind::Aegis,
            decryption_status: status,
            otp_type,
            issuer,
            account_name,
            secret: Zeroizing::new(secret_raw.to_owned()),
            algorithm,
            digits,
            period,
            counter,
            note,
            kdf_summary: kdf_summary.clone(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2FAS
// ---------------------------------------------------------------------------

fn process_2fas(
    root: &serde_json::Map<String, Value>,
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    check_cancelled(cancelled)?;
    let encrypted = root
        .get("servicesEncrypted")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(enc_blob) = encrypted {
        let parts: Vec<&str> = enc_blob.split(':').collect();
        if parts.len() != 3 {
            return Err(ParseError::Malformed);
        }
        let ct_with_tag = decode_base64_flexible(parts[0])?;
        let salt = decode_base64_flexible(parts[1])?;
        let iv = decode_base64_flexible(parts[2])?;
        if ct_with_tag.len() < 16 || salt.is_empty() || salt.len() > 512 || iv.len() != 12 {
            return Err(ParseError::Malformed);
        }

        let kdf_summary = format!(
            "pbkdf2-hmac-sha256(iterations={TWOFAS_PBKDF2_ITERATIONS}); cipher=aes-256-gcm"
        );

        let Some(pw) = password else {
            return Ok(RecoveryOutcome::Locked {
                app: AppKind::TwoFas,
                kdf_summary,
                operation: "offline 2FAS backup inspection (encrypted, password required)",
            });
        };

        let key = pbkdf2_sha256_key(pw.as_bytes(), &salt, TWOFAS_PBKDF2_ITERATIONS)
            .map_err(map_crypto_err)?;
        let plaintext = match aes_256_gcm_decrypt_combined(&key, &iv, &ct_with_tag) {
            Ok(pt) => pt,
            Err(_) => {
                return Ok(RecoveryOutcome::WrongPassword {
                    app: AppKind::TwoFas,
                    kdf_summary,
                    operation: "offline 2FAS backup decryption failed",
                });
            }
        };

        check_cancelled(cancelled)?;
        let parsed: Value =
            serde_json::from_slice(&plaintext).map_err(|_| ParseError::Malformed)?;
        let services = parsed
            .as_array()
            .or_else(|| parsed.get("services").and_then(Value::as_array))
            .ok_or(ParseError::Malformed)?;
        let entries = parse_2fas_services(
            services,
            DecryptionStatus::Decrypted,
            Some(kdf_summary),
            max_records,
            cancelled,
        )?;
        return Ok(RecoveryOutcome::Entries {
            app: AppKind::TwoFas,
            decryption_status: DecryptionStatus::Decrypted,
            entries,
            operation: "authenticated offline 2FAS backup decryption and TOTP recovery",
        });
    }

    let services = root
        .get("services")
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    let entries = parse_2fas_services(
        services,
        DecryptionStatus::Plaintext,
        None,
        max_records,
        cancelled,
    )?;
    Ok(RecoveryOutcome::Entries {
        app: AppKind::TwoFas,
        decryption_status: DecryptionStatus::Plaintext,
        entries,
        operation: "offline 2FAS plaintext backup parsing",
    })
}

fn parse_2fas_services(
    services: &[Value],
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<TotpEntry>, ParseError> {
    if services.len() > max_records {
        return Err(ParseError::RecordLimit);
    }

    let mut out = Vec::with_capacity(services.len());
    for item in services {
        check_cancelled(cancelled)?;
        let obj = item.as_object().ok_or(ParseError::Malformed)?;
        let secret_raw = obj
            .get("secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ParseError::Malformed)?;
        let otp = obj.get("otp").and_then(Value::as_object);

        let otp_type = normalize_otp_type(
            otp.and_then(|o| o.get("tokenType"))
                .and_then(Value::as_str)
                .unwrap_or("TOTP"),
        );
        let name = non_empty_str(obj.get("name"));
        let issuer = otp
            .and_then(|o| non_empty_str(o.get("issuer")))
            .or_else(|| name.clone());
        let account_name = otp
            .and_then(|o| non_empty_str(o.get("account")))
            .or_else(|| otp.and_then(|o| non_empty_str(o.get("label"))))
            .or(name);
        let algorithm = Some(
            otp.and_then(|o| o.get("algorithm"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "SHA1".to_owned()),
        );
        let digits = otp
            .and_then(|o| o.get("digits"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| Some(default_digits(&otp_type)));
        let period = if otp_type == "hotp" {
            None
        } else {
            otp.and_then(|o| o.get("period"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .or(Some(30))
        };
        let counter = if otp_type == "hotp" {
            otp.and_then(|o| o.get("counter"))
                .and_then(Value::as_u64)
                .or(Some(0))
        } else {
            otp.and_then(|o| o.get("counter")).and_then(Value::as_u64)
        };

        out.push(TotpEntry {
            app: AppKind::TwoFas,
            decryption_status: status,
            otp_type,
            issuer,
            account_name,
            secret: Zeroizing::new(secret_raw.to_owned()),
            algorithm,
            digits,
            period,
            counter,
            note: None,
            kdf_summary: kdf_summary.clone(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// andOTP (v2 & v1)
// ---------------------------------------------------------------------------

/// Decrypt an andOTP v2 payload (`iterations[4 BE] || salt[12] || iv[12] || ct || tag[16]`).
pub fn decrypt_andotp_v2(
    bytes: &[u8],
    password: &str,
) -> Result<(Zeroizing<Vec<u8>>, u32), CryptoError> {
    if bytes.len() < 4 + 12 + 12 + 16 {
        return Err(CryptoError::InvalidParameters);
    }
    let iterations = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::WorkFactorLimit);
    }
    let salt = &bytes[4..16];
    let iv = &bytes[16..28];
    let ct_with_tag = &bytes[28..];
    let key = pbkdf2_sha1_key(password.as_bytes(), salt, iterations)?;
    let pt = aes_256_gcm_decrypt_combined(&key, iv, ct_with_tag)?;
    Ok((pt, iterations))
}

/// Decrypt an andOTP v1 payload (`iv[12] || ct || tag[16]` with `SHA-256(password)`).
pub fn decrypt_andotp_v1(bytes: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if bytes.len() < 12 + 16 {
        return Err(CryptoError::InvalidParameters);
    }
    let iv = &bytes[0..12];
    let ct_with_tag = &bytes[12..];
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&Sha256::digest(password.as_bytes()));
    aes_256_gcm_decrypt_combined(&key, iv, ct_with_tag)
}

fn process_andotp_encrypted(
    bytes: &[u8],
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    check_cancelled(cancelled)?;
    if bytes.len() < 28 {
        return Err(ParseError::Malformed);
    }

    let v2_iter = if bytes.len() >= 44 {
        let iter = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        if (1..=MAX_PBKDF2_ITERATIONS).contains(&iter) {
            Some(iter)
        } else {
            None
        }
    } else {
        None
    };

    let default_kdf_summary = match v2_iter {
        Some(iter) => format!("andotp-v2 pbkdf2-hmac-sha1(iterations={iter}); cipher=aes-256-gcm"),
        None => "andotp-v1 sha256; cipher=aes-256-gcm".to_owned(),
    };

    let Some(pw) = password else {
        return Ok(RecoveryOutcome::Locked {
            app: AppKind::AndOtp,
            kdf_summary: default_kdf_summary,
            operation: "offline andOTP backup inspection (encrypted, password required)",
        });
    };

    let (plaintext, kdf_summary) = if let Some(iter) = v2_iter {
        match decrypt_andotp_v2(bytes, pw) {
            Ok((pt, _)) => (
                pt,
                format!("andotp-v2 pbkdf2-hmac-sha1(iterations={iter}); cipher=aes-256-gcm"),
            ),
            Err(_) => match decrypt_andotp_v1(bytes, pw) {
                Ok(pt) => (pt, "andotp-v1 sha256; cipher=aes-256-gcm".to_owned()),
                Err(_) => {
                    return Ok(RecoveryOutcome::WrongPassword {
                        app: AppKind::AndOtp,
                        kdf_summary: default_kdf_summary,
                        operation: "offline andOTP backup decryption failed",
                    });
                }
            },
        }
    } else {
        match decrypt_andotp_v1(bytes, pw) {
            Ok(pt) => (pt, "andotp-v1 sha256; cipher=aes-256-gcm".to_owned()),
            Err(_) => {
                return Ok(RecoveryOutcome::WrongPassword {
                    app: AppKind::AndOtp,
                    kdf_summary: default_kdf_summary,
                    operation: "offline andOTP backup decryption failed",
                });
            }
        }
    };

    check_cancelled(cancelled)?;
    let parsed: Value = serde_json::from_slice(&plaintext).map_err(|_| ParseError::Malformed)?;
    let arr = parsed.as_array().ok_or(ParseError::Malformed)?;
    let entries = parse_andotp_entries(
        arr,
        DecryptionStatus::Decrypted,
        Some(kdf_summary),
        max_records,
        cancelled,
    )?;

    Ok(RecoveryOutcome::Entries {
        app: AppKind::AndOtp,
        decryption_status: DecryptionStatus::Decrypted,
        entries,
        operation: "authenticated offline andOTP backup decryption and TOTP recovery",
    })
}

fn parse_andotp_entries(
    arr: &[Value],
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<TotpEntry>, ParseError> {
    if arr.len() > max_records {
        return Err(ParseError::RecordLimit);
    }

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        check_cancelled(cancelled)?;
        let obj = item.as_object().ok_or(ParseError::Malformed)?;
        let secret_raw = obj
            .get("secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ParseError::Malformed)?;
        let otp_type = normalize_otp_type(obj.get("type").and_then(Value::as_str).unwrap_or("TOTP"));
        let raw_issuer = non_empty_str(obj.get("issuer"));
        let raw_label = non_empty_str(obj.get("label"));
        let (issuer, account_name) = split_issuer_and_label(raw_issuer, raw_label);

        let algorithm = Some(
            obj.get("algorithm")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "SHA1".to_owned()),
        );
        let digits = obj
            .get("digits")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| Some(default_digits(&otp_type)));
        let period = if otp_type == "hotp" {
            None
        } else {
            obj.get("period")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .or(Some(30))
        };
        let counter = if otp_type == "hotp" {
            obj.get("counter").and_then(Value::as_u64).or(Some(0))
        } else {
            obj.get("counter").and_then(Value::as_u64)
        };
        let note = obj
            .get("tags")
            .and_then(Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .map(|joined| format!("tags: {joined}"));

        out.push(TotpEntry {
            app: AppKind::AndOtp,
            decryption_status: status,
            otp_type,
            issuer,
            account_name,
            secret: Zeroizing::new(secret_raw.to_owned()),
            algorithm,
            digits,
            period,
            counter,
            note,
            kdf_summary: kdf_summary.clone(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Ente Auth Encrypted JSON
// ---------------------------------------------------------------------------

fn process_ente_encrypted(
    root: &serde_json::Map<String, Value>,
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    check_cancelled(cancelled)?;
    let kdf = root
        .get("kdfParams")
        .and_then(Value::as_object)
        .ok_or(ParseError::Malformed)?;
    let mem_limit = kdf
        .get("memLimit")
        .and_then(Value::as_u64)
        .ok_or(ParseError::Malformed)?;
    let ops_limit = kdf
        .get("opsLimit")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(ParseError::Malformed)?;
    let lanes = kdf
        .get("lanes")
        .or_else(|| kdf.get("parallelism"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);

    validate_argon2_params(mem_limit, ops_limit, lanes).map_err(map_crypto_err)?;

    let salt_b64 = kdf
        .get("salt")
        .and_then(Value::as_str)
        .ok_or(ParseError::Malformed)?;
    let salt = decode_base64_flexible(salt_b64)?;
    if salt.len() < 8 || salt.len() > 64 {
        return Err(ParseError::Malformed);
    }

    let enc_b64 = root
        .get("encryptedData")
        .and_then(Value::as_str)
        .ok_or(ParseError::Malformed)?;
    let ciphertext = decode_base64_flexible(enc_b64)?;
    if ciphertext.len() < 16 {
        return Err(ParseError::Malformed);
    }

    let nonce_b64 = root
        .get("nonce")
        .or_else(|| root.get("header"))
        .or_else(|| kdf.get("nonce"))
        .and_then(Value::as_str)
        .ok_or(ParseError::Malformed)?;
    let nonce_vec = decode_base64_flexible(nonce_b64)?;
    if nonce_vec.len() != 24 {
        return Err(ParseError::Malformed);
    }
    let nonce: [u8; 24] = nonce_vec.try_into().unwrap();

    let cipher_hint = root
        .get("cipher")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let cipher_desc = cipher_hint
        .as_deref()
        .unwrap_or("xsalsa20-poly1305/xchacha20-poly1305");

    let kdf_summary = format!(
        "argon2id(mem_limit={mem_limit}, ops_limit={ops_limit}, lanes={lanes}); cipher={cipher_desc}"
    );

    let Some(pw) = password else {
        return Ok(RecoveryOutcome::Locked {
            app: AppKind::EnteAuth,
            kdf_summary,
            operation: "offline Ente Auth backup inspection (encrypted, password required)",
        });
    };

    check_cancelled(cancelled)?;
    let key = argon2id_derive_key(pw.as_bytes(), &salt, mem_limit, ops_limit, lanes)
        .map_err(map_crypto_err)?;
    check_cancelled(cancelled)?;

    let (plaintext, matched_cipher) = match cipher_hint.as_deref() {
        Some("xchacha20-poly1305") | Some("xchacha20poly1305") => {
            match xchacha20_poly1305_decrypt(&ciphertext, &nonce, &key, &[]) {
                Ok(pt) => (pt, "xchacha20-poly1305"),
                Err(_) => {
                    return Ok(RecoveryOutcome::WrongPassword {
                        app: AppKind::EnteAuth,
                        kdf_summary,
                        operation: "offline Ente Auth backup decryption failed",
                    });
                }
            }
        }
        Some("xsalsa20-poly1305") | Some("secretbox") => {
            match crypto_secretbox_open(&ciphertext, &nonce, &key) {
                Ok(pt) => (pt, "xsalsa20-poly1305"),
                Err(_) => {
                    return Ok(RecoveryOutcome::WrongPassword {
                        app: AppKind::EnteAuth,
                        kdf_summary,
                        operation: "offline Ente Auth backup decryption failed",
                    });
                }
            }
        }
        _ => {
            if let Ok(pt) = crypto_secretbox_open(&ciphertext, &nonce, &key) {
                (pt, "xsalsa20-poly1305")
            } else if let Ok(pt) = xchacha20_poly1305_decrypt(&ciphertext, &nonce, &key, &[]) {
                (pt, "xchacha20-poly1305")
            } else {
                return Ok(RecoveryOutcome::WrongPassword {
                    app: AppKind::EnteAuth,
                    kdf_summary,
                    operation: "offline Ente Auth backup decryption failed",
                });
            }
        }
    };

    let resolved_kdf_summary = format!(
        "argon2id(mem_limit={mem_limit}, ops_limit={ops_limit}, lanes={lanes}); cipher={matched_cipher}"
    );
    let text = std::str::from_utf8(&plaintext).map_err(|_| ParseError::Malformed)?;
    parse_uri_document(
        text,
        DecryptionStatus::Decrypted,
        Some(resolved_kdf_summary),
        max_records,
        cancelled,
    )
}

// ---------------------------------------------------------------------------
// Plaintext `otpauth://` and Google Authenticator `otpauth-migration://`
// ---------------------------------------------------------------------------

fn parse_uri_document(
    text: &str,
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<RecoveryOutcome, ParseError> {
    let mut entries = Vec::new();
    let mut saw_google = false;
    let mut saw_ente = false;

    for raw_line in text.lines() {
        check_cancelled(cancelled)?;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("otpauth-migration://") {
            saw_google = true;
            let decoded = parse_google_migration_uri(
                line,
                status,
                kdf_summary.clone(),
                max_records.saturating_sub(entries.len()),
                cancelled,
            )?;
            entries.extend(decoded);
        } else if lower.starts_with("otpauth://") {
            saw_ente = true;
            if entries.len() >= max_records {
                return Err(ParseError::RecordLimit);
            }
            let entry = parse_otpauth_uri(line, AppKind::EnteAuth, status, kdf_summary.clone())?;
            entries.push(entry);
        } else {
            return Err(ParseError::Malformed);
        }
    }

    if entries.is_empty() {
        return Err(ParseError::Malformed);
    }

    let primary_app = if saw_google && !saw_ente {
        AppKind::GoogleAuthenticator
    } else {
        AppKind::EnteAuth
    };
    let operation = match (primary_app, status) {
        (AppKind::GoogleAuthenticator, _) => {
            "offline Google Authenticator migration payload protobuf decoding"
        }
        (_, DecryptionStatus::Decrypted) => {
            "authenticated offline Ente Auth backup decryption and TOTP recovery"
        }
        _ => "offline Ente Auth otpauth URI export parsing",
    };

    Ok(RecoveryOutcome::Entries {
        app: primary_app,
        decryption_status: status,
        entries,
        operation,
    })
}

/// Parse a single `otpauth://<type>/<label>?<params>` URI.
pub fn parse_otpauth_uri(
    uri: &str,
    app: AppKind,
    status: DecryptionStatus,
    kdf_summary: Option<String>,
) -> Result<TotpEntry, ParseError> {
    let rest = strip_scheme_ci(uri, "otpauth://").ok_or(ParseError::Malformed)?;
    let (authority_and_path, query) = rest.split_once('?').ok_or(ParseError::Malformed)?;
    let (raw_type, raw_label) = authority_and_path
        .split_once('/')
        .unwrap_or((authority_and_path, ""));

    let otp_type = normalize_otp_type(raw_type);
    if !matches!(otp_type.as_str(), "totp" | "hotp" | "steam") {
        return Err(ParseError::Malformed);
    }

    let decoded_label = percent_decode(raw_label)?;
    let mut secret: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm: Option<String> = None;
    let mut digits: Option<u32> = None;
    let mut period: Option<u32> = None;
    let mut counter: Option<u64> = None;
    let mut note: Option<String> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = k.trim().to_ascii_lowercase();
        let val = percent_decode(v)?;
        match key.as_str() {
            "secret" => {
                let cleaned: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                if !cleaned.is_empty() {
                    secret = Some(Zeroizing::new(cleaned));
                }
            }
            "issuer" => {
                let t = val.trim();
                if !t.is_empty() {
                    query_issuer = Some(t.to_owned());
                }
            }
            "algorithm" => {
                let t = val.trim().to_ascii_uppercase();
                if !t.is_empty() {
                    algorithm = Some(t);
                }
            }
            "digits" => {
                digits = Some(val.trim().parse::<u32>().map_err(|_| ParseError::Malformed)?);
            }
            "period" => {
                period = Some(val.trim().parse::<u32>().map_err(|_| ParseError::Malformed)?);
            }
            "counter" => {
                counter = Some(val.trim().parse::<u64>().map_err(|_| ParseError::Malformed)?);
            }
            "note" => {
                let t = val.trim();
                if !t.is_empty() {
                    note = Some(t.to_owned());
                }
            }
            _ => {}
        }
    }

    let secret = secret.ok_or(ParseError::Malformed)?;
    let label_opt = {
        let trimmed = decoded_label.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    let (issuer, account_name) = split_issuer_and_label(query_issuer, label_opt);

    let digits = digits.or_else(|| Some(default_digits(&otp_type)));
    let period = if otp_type == "hotp" {
        None
    } else {
        period.or(Some(30))
    };
    let counter = if otp_type == "hotp" {
        counter.or(Some(0))
    } else {
        counter
    };

    Ok(TotpEntry {
        app,
        decryption_status: status,
        otp_type,
        issuer,
        account_name,
        secret,
        algorithm: algorithm.or_else(|| Some("SHA1".to_owned())),
        digits,
        period,
        counter,
        note,
        kdf_summary,
    })
}

/// Parse a Google Authenticator `otpauth-migration://offline?data=...` URI.
pub fn parse_google_migration_uri(
    uri: &str,
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    remaining_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<TotpEntry>, ParseError> {
    let rest = strip_scheme_ci(uri, "otpauth-migration://").ok_or(ParseError::Malformed)?;
    let (_, query) = rest.split_once('?').ok_or(ParseError::Malformed)?;

    let mut data_param: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case("data")
        {
            data_param = Some(percent_decode(v)?);
            break;
        }
    }
    let data_b64 = data_param.ok_or(ParseError::Malformed)?;
    let normalized_b64: String = data_b64
        .chars()
        .map(|c| if c == ' ' { '+' } else { c })
        .filter(|c| !c.is_ascii_control())
        .collect();
    let payload = Zeroizing::new(decode_base64_flexible(&normalized_b64)?);

    decode_google_migration_payload(&payload, status, kdf_summary, remaining_records, cancelled)
}

/// Pure-Rust protobuf wire decoder for Google Authenticator `MigrationPayload`.
pub fn decode_google_migration_payload(
    payload: &[u8],
    status: DecryptionStatus,
    kdf_summary: Option<String>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<TotpEntry>, ParseError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos < payload.len() {
        check_cancelled(cancelled)?;
        let tag = read_varint(payload, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;

        match (field_number, wire_type) {
            (1, 2) => {
                if entries.len() >= max_records {
                    return Err(ParseError::RecordLimit);
                }
                let msg = read_length_delimited(payload, &mut pos)?;
                let entry = decode_otp_parameters(msg, status, kdf_summary.clone())?;
                entries.push(entry);
            }
            _ => skip_wire_field(payload, &mut pos, wire_type)?,
        }
    }

    if entries.is_empty() {
        return Err(ParseError::Malformed);
    }
    Ok(entries)
}

fn decode_otp_parameters(
    msg: &[u8],
    status: DecryptionStatus,
    kdf_summary: Option<String>,
) -> Result<TotpEntry, ParseError> {
    let mut pos = 0usize;
    let mut secret_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut name: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm_enum: u64 = 0;
    let mut digits_enum: u64 = 0;
    let mut otp_type_enum: u64 = 0;
    let mut counter: Option<u64> = None;

    while pos < msg.len() {
        let tag = read_varint(msg, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;

        match (field_number, wire_type) {
            (1, 2) => {
                let raw = read_length_delimited(msg, &mut pos)?;
                if raw.is_empty() {
                    return Err(ParseError::Malformed);
                }
                secret_bytes = Some(Zeroizing::new(raw.to_vec()));
            }
            (2, 2) => {
                let raw = read_length_delimited(msg, &mut pos)?;
                let s = std::str::from_utf8(raw).map_err(|_| ParseError::Malformed)?;
                if !s.trim().is_empty() {
                    name = Some(s.trim().to_owned());
                }
            }
            (3, 2) => {
                let raw = read_length_delimited(msg, &mut pos)?;
                let s = std::str::from_utf8(raw).map_err(|_| ParseError::Malformed)?;
                if !s.trim().is_empty() {
                    issuer = Some(s.trim().to_owned());
                }
            }
            (4, 0) => {
                algorithm_enum = read_varint(msg, &mut pos)?;
            }
            (5, 0) => {
                digits_enum = read_varint(msg, &mut pos)?;
            }
            (6, 0) => {
                otp_type_enum = read_varint(msg, &mut pos)?;
            }
            (7, 0) => {
                counter = Some(read_varint(msg, &mut pos)?);
            }
            _ => skip_wire_field(msg, &mut pos, wire_type)?,
        }
    }

    let secret_raw = secret_bytes.ok_or(ParseError::Malformed)?;
    let secret_b32 = encode_base32_nopad(&secret_raw);

    let algorithm = match algorithm_enum {
        0 | 1 => "SHA1",
        2 => "SHA256",
        3 => "SHA512",
        4 => "MD5",
        _ => return Err(ParseError::Malformed),
    };
    let digits = match digits_enum {
        0 | 1 => 6,
        2 => 8,
        _ => return Err(ParseError::Malformed),
    };
    let otp_type = match otp_type_enum {
        0 | 2 => "totp",
        1 => "hotp",
        _ => return Err(ParseError::Malformed),
    };
    let period = if otp_type == "hotp" { None } else { Some(30) };
    let counter = if otp_type == "hotp" {
        counter.or(Some(0))
    } else {
        counter
    };

    let (resolved_issuer, resolved_account) = split_issuer_and_label(issuer, name);

    Ok(TotpEntry {
        app: AppKind::GoogleAuthenticator,
        decryption_status: status,
        otp_type: otp_type.to_owned(),
        issuer: resolved_issuer,
        account_name: resolved_account,
        secret: secret_b32,
        algorithm: Some(algorithm.to_owned()),
        digits: Some(digits),
        period,
        counter,
        note: None,
        kdf_summary,
    })
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, ParseError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= buf.len() {
            return Err(ParseError::Malformed);
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err(ParseError::Malformed);
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ParseError::Malformed)
}

fn read_length_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ParseError> {
    let len_u64 = read_varint(buf, pos)?;
    let len = usize::try_from(len_u64).map_err(|_| ParseError::Malformed)?;
    let end = pos.checked_add(len).ok_or(ParseError::Malformed)?;
    if end > buf.len() {
        return Err(ParseError::Malformed);
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_wire_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), ParseError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos.checked_add(8).ok_or(ParseError::Malformed)?;
            if end > buf.len() {
                return Err(ParseError::Malformed);
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_length_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos.checked_add(4).ok_or(ParseError::Malformed)?;
            if end > buf.len() {
                return Err(ParseError::Malformed);
            }
            *pos = end;
            Ok(())
        }
        _ => Err(ParseError::Malformed),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn strip_scheme_ci<'a>(uri: &'a str, scheme: &str) -> Option<&'a str> {
    if uri.len() >= scheme.len() && uri[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&uri[scheme.len()..])
    } else {
        None
    }
}

fn percent_decode(input: &str) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ParseError::Malformed);
            }
            let hi = from_hex_digit(bytes[i + 1]).ok_or(ParseError::Malformed)?;
            let lo = from_hex_digit(bytes[i + 2]).ok_or(ParseError::Malformed)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = std::str::from_utf8(&out)
        .map_err(|_| ParseError::Malformed)?
        .to_owned();
    Ok(s)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_flexible(s: &str) -> Result<Vec<u8>, ParseError> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(decoded) = STANDARD.decode(cleaned.as_bytes()) {
        return Ok(decoded);
    }
    STANDARD_NO_PAD
        .decode(cleaned.trim_end_matches('=').as_bytes())
        .map_err(|_| ParseError::Malformed)
}

fn decode_hex_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, ParseError> {
    let hex_str = obj
        .get(field)
        .and_then(Value::as_str)
        .ok_or(ParseError::Malformed)?;
    let bytes = hex::decode(hex_str.trim()).map_err(|_| ParseError::Malformed)?;
    if let Some(len) = expected_len
        && bytes.len() != len
    {
        return Err(ParseError::Malformed);
    }
    Ok(bytes)
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_otp_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hotp" => "hotp".to_owned(),
        "steam" => "steam".to_owned(),
        "yandex" => "yandex".to_owned(),
        "totp" => "totp".to_owned(),
        other => other.to_owned(),
    }
}

fn default_digits(otp_type: &str) -> u32 {
    if otp_type == "steam" { 5 } else { 6 }
}

fn split_issuer_and_label(
    issuer: Option<String>,
    label: Option<String>,
) -> (Option<String>, Option<String>) {
    match (issuer, label) {
        (None, Some(lbl)) => {
            if let Some((iss, acct)) = lbl.split_once(':') {
                let iss_t = iss.trim();
                let acct_t = acct.trim();
                let iss_opt = (!iss_t.is_empty()).then(|| iss_t.to_owned());
                let acct_opt = (!acct_t.is_empty()).then(|| acct_t.to_owned());
                (iss_opt, acct_opt)
            } else {
                (None, Some(lbl))
            }
        }
        (Some(iss), Some(lbl)) => {
            if let Some((prefix, acct)) = lbl.split_once(':')
                && prefix.trim().eq_ignore_ascii_case(&iss)
            {
                let acct_t = acct.trim();
                if !acct_t.is_empty() {
                    return (Some(iss), Some(acct_t.to_owned()));
                }
            }
            (Some(iss), Some(lbl))
        }
        other => other,
    }
}

fn map_crypto_err(err: CryptoError) -> ParseError {
    match err {
        CryptoError::WorkFactorLimit => ParseError::WorkFactorLimit,
        CryptoError::Cancelled => ParseError::Cancelled,
        CryptoError::InvalidParameters
        | CryptoError::KdfFailed
        | CryptoError::AuthenticationFailed => ParseError::Malformed,
    }
}

/// Clear sensitive string bytes when done (utility for callers/tests).
pub fn zeroize_string(mut s: String) {
    s.zeroize();
}
