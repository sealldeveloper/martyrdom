//! Ethereum Web3 Secret Storage (Keystore V3, `UTC--*.json`) parser and authenticated decryptor.

use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{
    crypto::{
        CryptoError, MAX_PBKDF2_ITERATIONS, aes_128_ctr_apply, ct_eq, keccak256_two,
        pbkdf2_hmac_sha256, scrypt, validate_scrypt_params,
    },
    model::{WalletRecoveryOutcome, Warning, decode_hex_optional_prefix},
};

const MAX_CIPHERTEXT_BYTES: usize = 4096;
const MAX_SALT_BYTES: usize = 128;

#[derive(Debug, Clone)]
enum EthKdf {
    Scrypt {
        n: usize,
        r: usize,
        p: usize,
        salt: Vec<u8>,
    },
    Pbkdf2 {
        c: u32,
        salt: Vec<u8>,
    },
}

struct ParsedKeystoreV3 {
    wallet_id: Option<String>,
    address: Option<String>,
    ciphertext: Vec<u8>,
    iv: [u8; 16],
    mac: [u8; 32],
    kdf: EthKdf,
    kdf_summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthParseError {
    NotKeystoreV3,
    Malformed(&'static str),
}

/// Quick structural check to identify an Ethereum Keystore V3 JSON document.
pub fn is_ethereum_keystore_v3(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let version_ok = obj.get("version").and_then(Value::as_u64) == Some(3);
    let has_crypto = obj.get("crypto").or_else(|| obj.get("Crypto")).is_some();
    version_ok && has_crypto
}

fn parse_keystore_v3(value: &Value) -> Result<ParsedKeystoreV3, EthParseError> {
    let obj = value.as_object().ok_or(EthParseError::NotKeystoreV3)?;
    if obj.get("version").and_then(Value::as_u64) != Some(3) {
        return Err(EthParseError::NotKeystoreV3);
    }
    let crypto = obj
        .get("crypto")
        .or_else(|| obj.get("Crypto"))
        .and_then(Value::as_object)
        .ok_or(EthParseError::Malformed("missing crypto object"))?;

    let cipher = crypto
        .get("cipher")
        .and_then(Value::as_str)
        .ok_or(EthParseError::Malformed("missing cipher name"))?;
    if !cipher.eq_ignore_ascii_case("aes-128-ctr") {
        return Err(EthParseError::Malformed("unsupported keystore cipher"));
    }

    let ciphertext = crypto
        .get("ciphertext")
        .and_then(Value::as_str)
        .and_then(decode_hex_optional_prefix)
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_CIPHERTEXT_BYTES)
        .ok_or(EthParseError::Malformed("invalid or missing ciphertext hex"))?;

    let iv_vec = crypto
        .get("cipherparams")
        .and_then(Value::as_object)
        .and_then(|cp| cp.get("iv"))
        .and_then(Value::as_str)
        .and_then(decode_hex_optional_prefix)
        .ok_or(EthParseError::Malformed("invalid or missing cipherparams.iv"))?;
    let iv: [u8; 16] = iv_vec
        .try_into()
        .map_err(|_| EthParseError::Malformed("cipherparams.iv must be 16 bytes"))?;

    let mac_vec = crypto
        .get("mac")
        .and_then(Value::as_str)
        .and_then(decode_hex_optional_prefix)
        .ok_or(EthParseError::Malformed("invalid or missing mac hex"))?;
    let mac: [u8; 32] = mac_vec
        .try_into()
        .map_err(|_| EthParseError::Malformed("mac must be 32 bytes"))?;

    let kdf_name = crypto
        .get("kdf")
        .and_then(Value::as_str)
        .ok_or(EthParseError::Malformed("missing kdf name"))?;
    let kdfparams = crypto
        .get("kdfparams")
        .and_then(Value::as_object)
        .ok_or(EthParseError::Malformed("missing kdfparams object"))?;

    let dklen = kdfparams
        .get("dklen")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(EthParseError::Malformed("missing or invalid kdfparams.dklen"))?;
    if dklen != 32 {
        return Err(EthParseError::Malformed("kdfparams.dklen must be 32"));
    }

    let salt = kdfparams
        .get("salt")
        .and_then(Value::as_str)
        .and_then(decode_hex_optional_prefix)
        .filter(|s| !s.is_empty() && s.len() <= MAX_SALT_BYTES)
        .ok_or(EthParseError::Malformed("missing or invalid kdfparams.salt"))?;

    let (kdf, kdf_summary) = if kdf_name.eq_ignore_ascii_case("scrypt") {
        let n = kdfparams
            .get("n")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(EthParseError::Malformed("missing or invalid scrypt n"))?;
        let r = kdfparams
            .get("r")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(EthParseError::Malformed("missing or invalid scrypt r"))?;
        let p = kdfparams
            .get("p")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(EthParseError::Malformed("missing or invalid scrypt p"))?;
        let summary = format!("scrypt(N={n},r={r},p={p},dklen={dklen})");
        (
            EthKdf::Scrypt {
                n,
                r,
                p,
                salt,
            },
            summary,
        )
    } else if kdf_name.eq_ignore_ascii_case("pbkdf2") {
        let c = kdfparams
            .get("c")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(EthParseError::Malformed("missing or invalid pbkdf2 c"))?;
        let prf = kdfparams
            .get("prf")
            .and_then(Value::as_str)
            .ok_or(EthParseError::Malformed("missing pbkdf2 prf"))?;
        if !prf.eq_ignore_ascii_case("hmac-sha256") {
            return Err(EthParseError::Malformed("unsupported pbkdf2 prf"));
        }
        let summary = format!("pbkdf2-hmac-sha256(c={c},dklen={dklen})");
        (EthKdf::Pbkdf2 { c, salt }, summary)
    } else {
        return Err(EthParseError::Malformed("unsupported keystore kdf"));
    };

    let wallet_id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .map(str::to_owned);

    let address = obj
        .get("address")
        .and_then(Value::as_str)
        .and_then(|raw| {
            let trimmed = raw.trim();
            let hex_part = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if hex_part.len() == 40 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(format!("0x{}", hex_part.to_ascii_lowercase()))
            } else {
                None
            }
        });

    Ok(ParsedKeystoreV3 {
        wallet_id,
        address,
        ciphertext,
        iv,
        mac,
        kdf,
        kdf_summary,
    })
}

/// Analyze and optionally decrypt an Ethereum Keystore V3 JSON document.
pub fn recover_ethereum_keystore(
    value: &Value,
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, Result<EthParseError, CryptoError>> {
    let parsed = parse_keystore_v3(value).map_err(Ok)?;

    let mut addresses = Vec::new();
    if let Some(addr) = parsed.address {
        addresses.push(addr);
    }

    let mut extra_metadata = Map::new();
    extra_metadata.insert("cipher".into(), json!("aes-128-ctr"));
    extra_metadata.insert("keystore_version".into(), json!(3));

    // Validate KDF bounds upfront even in inventory mode so abusive files are flagged clearly.
    let kdf_bounds_ok = match &parsed.kdf {
        EthKdf::Scrypt { n, r, p, .. } => validate_scrypt_params(*n, *r, *p).is_ok(),
        EthKdf::Pbkdf2 { c, .. } => *c >= 1 && *c <= MAX_PBKDF2_ITERATIONS,
    };

    let mut warnings = Vec::new();
    if !kdf_bounds_ok {
        warnings.push(Warning {
            code: "KDF_PARAMS_OUT_OF_BOUNDS".into(),
            message: "Ethereum Keystore V3 KDF parameters exceed offline safety bounds".into(),
        });
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Ethereum Keystore V3",
            decryption_status: "locked",
            operation: "offline Ethereum Keystore V3 inspection (KDF parameters out of bounds)",
            wallet_id: parsed.wallet_id,
            addresses,
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(parsed.kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    }

    let Some(pass) = password else {
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Ethereum Keystore V3",
            decryption_status: "locked",
            operation: "offline Ethereum Keystore V3 metadata extraction (password required)",
            wallet_id: parsed.wallet_id,
            addresses,
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(parsed.kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    };

    let mut dk = Zeroizing::new([0u8; 32]);
    let kdf_res = match &parsed.kdf {
        EthKdf::Scrypt { n, r, p, salt, .. } => {
            scrypt(pass.as_bytes(), salt, *n, *r, *p, &mut *dk, Some(cancelled))
        }
        EthKdf::Pbkdf2 { c, salt, .. } => {
            pbkdf2_hmac_sha256(pass.as_bytes(), salt, *c, &mut *dk, Some(cancelled))
        }
    };
    if let Err(err) = kdf_res {
        if err == CryptoError::Cancelled {
            return Err(Err(CryptoError::Cancelled));
        }
        warnings.push(Warning {
            code: "KDF_ERROR".into(),
            message: err.safe_summary().into(),
        });
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Ethereum Keystore V3",
            decryption_status: "wrong_password",
            operation: "offline Ethereum Keystore V3 decryption failed",
            wallet_id: parsed.wallet_id,
            addresses,
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(parsed.kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    }

    // Authenticate MAC = Keccak256(dk[16..32] || ciphertext) in constant time before decrypting!
    let computed_mac = keccak256_two(&dk[16..32], &parsed.ciphertext);
    if !ct_eq(&computed_mac, &parsed.mac) {
        warnings.push(Warning {
            code: "MAC_VERIFICATION_FAILED".into(),
            message: "Ethereum Keystore V3 Keccak-256 MAC verification failed".into(),
        });
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Ethereum Keystore V3",
            decryption_status: "wrong_password",
            operation: "offline Ethereum Keystore V3 metadata extraction (MAC mismatch)",
            wallet_id: parsed.wallet_id,
            addresses,
            xpubs: Vec::new(),
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 1,
            kdf_summary: Some(parsed.kdf_summary),
            extra_metadata,
            warnings,
            records_seen: 1,
        });
    }

    let mut aes_key = Zeroizing::new([0u8; 16]);
    aes_key.copy_from_slice(&dk[0..16]);
    let plaintext = aes_128_ctr_apply(&aes_key, &parsed.iv, &parsed.ciphertext);
    let private_key_hex = Zeroizing::new(hex::encode(&*plaintext));

    Ok(WalletRecoveryOutcome {
        wallet_app: "Ethereum Keystore V3",
        decryption_status: "decrypted",
        operation: "authenticated offline Ethereum Keystore V3 decryption",
        wallet_id: parsed.wallet_id,
        addresses,
        xpubs: Vec::new(),
        seed_phrase: None,
        private_key: Some(private_key_hex),
        master_key_hex: None,
        entropy_hex: None,
        encrypted_key_count: 1,
        kdf_summary: Some(parsed.kdf_summary),
        extra_metadata,
        warnings,
        records_seen: 1,
    })
}
