//! Electrum Desktop wallet (`default_wallet`, `Electrum/wallets/*`) parser and decryptor.
//!
//! Supports:
//! - Plaintext Electrum JSON wallets (`wallet_type`, `seed_version`, `seed`, `keystore`, `addresses`, `labels`)
//! - Field-encrypted Electrum JSON wallets (`use_encryption: true`) using password-based
//!   `SHA256(SHA256(password))` + 16-byte IV + AES-256-CBC PKCS#7 (or BIE1 fields)
//! - Whole-file Base64 `BIE1` ECIES wallets (`BIE1` + 33-byte secp256k1 pubkey + AES-128-CBC + HMAC-SHA256)

use std::{io::Read, sync::atomic::AtomicBool};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::ZlibDecoder;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{
    crypto::{
        CryptoError, aes_128_cbc_decrypt_pkcs7, aes_256_cbc_decrypt_pkcs7,
        secp256k1_ecdh_compressed, sha256d, validate_secp256k1_pubkey, verify_hmac_sha256,
    },
    ethereum::is_ethereum_keystore_v3,
    model::{WalletRecoveryOutcome, Warning, push_unique_bounded},
};

const BIE1_MAGIC: &[u8; 4] = b"BIE1";
const BIE1_MIN_BYTES: usize = 4 + 33 + 16 + 32;
const MAX_ADDRESSES: usize = 2_048;
const MAX_XPUBS: usize = 64;
const MAX_LABELS: usize = 512;
const MAX_DECOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElectrumParseError {
    NotElectrum,
    Malformed(&'static str),
    Cancelled,
}

/// Decode Base64 ignoring ASCII whitespace.
fn decode_base64_stripped(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    STANDARD.decode(cleaned.as_bytes()).ok()
}

/// Check if raw file bytes are a Base64-encoded Electrum `BIE1` ECIES container.
pub fn is_electrum_bie1_bytes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim();
    if trimmed.len() < 112 || !trimmed.starts_with("QklFM") {
        // Base64("BIE1") starts with "QklFM" (since B=0x42, I=0x49, E=0x45, 1=0x31 -> "QklFMQ" / "QklFM...")
        // Wait: "BIE1" in base64 is:
        // 0x42=01000010, 0x49=01001001, 0x45=01000101 -> Q(16) k(36) l(37) F(5)
        // 0x31=00110001 -> M(12)... -> "QklFM" is the exact 5-char prefix for any bytes starting with "BIE1"!
        return false;
    }
    let Some(decoded) = decode_base64_stripped(trimmed) else {
        return false;
    };
    decoded.len() >= BIE1_MIN_BYTES && &decoded[0..4] == BIE1_MAGIC
}

/// Check if a parsed JSON value looks like an Electrum wallet file.
pub fn is_electrum_json(value: &Value) -> bool {
    if is_ethereum_keystore_v3(value) {
        return false;
    }
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.contains_key("wallet_type")
        || obj.contains_key("seed_version")
        || obj.get("keystore").is_some_and(Value::is_object)
        || (obj.contains_key("use_encryption")
            && (obj.contains_key("seed")
                || obj.contains_key("addresses")
                || obj.contains_key("x1/")))
        || obj.get("x1/").is_some_and(Value::is_object)
}

struct Bie1Envelope<'a> {
    ephemeral_pubkey: [u8; 33],
    ciphertext: &'a [u8],
    mac: [u8; 32],
    mac_input: &'a [u8],
}

fn parse_bie1_envelope(decoded: &[u8]) -> Option<Bie1Envelope<'_>> {
    if decoded.len() < BIE1_MIN_BYTES || &decoded[0..4] != BIE1_MAGIC {
        return None;
    }
    let mut ephemeral_pubkey = [0u8; 33];
    ephemeral_pubkey.copy_from_slice(&decoded[4..37]);
    if !validate_secp256k1_pubkey(&ephemeral_pubkey) {
        return None;
    }
    let ct_end = decoded.len() - 32;
    let ciphertext = &decoded[37..ct_end];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return None;
    }
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&decoded[ct_end..]);
    Some(Bie1Envelope {
        ephemeral_pubkey,
        ciphertext,
        mac,
        mac_input: &decoded[..ct_end],
    })
}

fn decrypt_bie1_bytes(decoded: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let env = parse_bie1_envelope(decoded).ok_or(CryptoError::InvalidParameters)?;
    let privkey = sha256d(password.as_bytes());
    let shared = secp256k1_ecdh_compressed(&privkey, &env.ephemeral_pubkey)?;
    let mut derived = Zeroizing::new([0u8; 64]);
    derived.copy_from_slice(&Sha512::digest(&*shared));

    let mut iv = Zeroizing::new([0u8; 16]);
    let mut key_e = Zeroizing::new([0u8; 16]);
    let mut key_m = Zeroizing::new([0u8; 32]);
    iv.copy_from_slice(&derived[0..16]);
    key_e.copy_from_slice(&derived[16..32]);
    key_m.copy_from_slice(&derived[32..64]);

    if !verify_hmac_sha256(&*key_m, env.mac_input, &env.mac) {
        return Err(CryptoError::AuthenticationFailed);
    }

    aes_128_cbc_decrypt_pkcs7(&key_e, &iv, env.ciphertext)
}

fn maybe_zlib_decompress(raw: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, ElectrumParseError> {
    let trimmed_first = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
    if trimmed_first == Some(b'{') {
        return Ok(raw);
    }
    if raw.len() >= 2 && raw[0] == 0x78 {
        let mut decoder = ZlibDecoder::new(raw.as_slice()).take(MAX_DECOMPRESSED_BYTES + 1);
        let mut out = Zeroizing::new(Vec::new());
        decoder
            .read_to_end(&mut out)
            .map_err(|_| ElectrumParseError::Malformed("invalid compressed Electrum payload"))?;
        if out.len() as u64 > MAX_DECOMPRESSED_BYTES {
            return Err(ElectrumParseError::Malformed(
                "decompressed Electrum payload exceeded size limit",
            ));
        }
        return Ok(out);
    }
    Ok(raw)
}

/// Decrypt an Electrum whole-file `BIE1` encrypted wallet (or emit locked inventory).
pub fn recover_electrum_bie1(
    bytes: &[u8],
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, ElectrumParseError> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ElectrumParseError::Cancelled);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ElectrumParseError::NotElectrum)?;
    let decoded = decode_base64_stripped(text).ok_or(ElectrumParseError::NotElectrum)?;
    let _env = parse_bie1_envelope(&decoded)
        .ok_or(ElectrumParseError::Malformed("malformed Electrum BIE1 envelope"))?;

    let kdf_summary = "BIE1-ECIES(SHA256d+secp256k1+AES-128-CBC+HMAC-SHA256)".to_owned();
    let mut extra_metadata = Map::new();
    extra_metadata.insert("envelope_format".into(), json!("BIE1"));

    let Some(pass) = password else {
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Electrum",
            decryption_status: "locked",
            operation: "offline Electrum BIE1 wallet envelope inspection (password required)",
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
            warnings: Vec::new(),
            records_seen: 1,
        });
    };

    let decrypted = match decrypt_bie1_bytes(&decoded, pass) {
        Ok(pt) => pt,
        Err(CryptoError::AuthenticationFailed) => {
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Electrum",
                decryption_status: "wrong_password",
                operation: "offline Electrum BIE1 wallet inspection (HMAC verification failed)",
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
                warnings: vec![Warning {
                    code: "MAC_VERIFICATION_FAILED".into(),
                    message: "Electrum BIE1 HMAC-SHA256 verification failed".into(),
                }],
                records_seen: 1,
            });
        }
        Err(err) => {
            return Ok(WalletRecoveryOutcome {
                wallet_app: "Electrum",
                decryption_status: "wrong_password",
                operation: "offline Electrum BIE1 wallet decryption failed",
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
                warnings: vec![Warning {
                    code: "DECRYPTION_FAILED".into(),
                    message: err.safe_summary().into(),
                }],
                records_seen: 1,
            });
        }
    };

    let payload = maybe_zlib_decompress(decrypted)?;
    let value: Value = serde_json::from_slice(&payload)
        .map_err(|_| ElectrumParseError::Malformed("decrypted BIE1 payload was not valid JSON"))?;

    let mut outcome = recover_electrum_json(&value, Some(pass), cancelled)?;
    if outcome.decryption_status == "plaintext" {
        outcome.decryption_status = "decrypted";
        outcome.operation = "authenticated offline Electrum BIE1 wallet decryption";
    }
    outcome.kdf_summary = Some(kdf_summary);
    outcome
        .extra_metadata
        .insert("envelope_format".into(), json!("BIE1"));
    if outcome.encrypted_key_count == 0 {
        outcome.encrypted_key_count = 1;
    }
    Ok(outcome)
}

#[derive(Clone, Copy)]
enum FieldKind {
    Seed,
    XprvOrKey,
}

fn validate_decrypted_text(text: &str, kind: FieldKind) -> bool {
    if text.is_empty() || text.len() > 4096 {
        return false;
    }
    if !text.chars().all(|c| !c.is_control() || c == ' ') {
        return false;
    }
    match kind {
        FieldKind::Seed => text.split_whitespace().count() >= 1,
        FieldKind::XprvOrKey => {
            // Extended private keys (xprv/yprv/zprv/tprv/uprv/vprv/Ltpv/Mtpv) or WIF/hex key
            let trimmed = text.trim();
            !trimmed.is_empty() && trimmed.is_ascii()
        }
    }
}

fn decrypt_electrum_field(
    encoded: &str,
    password: &str,
    kind: FieldKind,
) -> Result<(Zeroizing<String>, &'static str), CryptoError> {
    let decoded = decode_base64_stripped(encoded).ok_or(CryptoError::PaddingError)?;

    // Check if field itself uses BIE1 ECIES (Electrum pw_hash_version == 3)
    if decoded.len() >= BIE1_MIN_BYTES && &decoded[0..4] == BIE1_MAGIC {
        let pt = decrypt_bie1_bytes(&decoded, password)?;
        let text = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::PaddingError)?;
        let ztext = Zeroizing::new(text);
        if !validate_decrypted_text(&ztext, kind) {
            return Err(CryptoError::PaddingError);
        }
        return Ok((ztext, "BIE1-ECIES(SHA256d+secp256k1+AES-128-CBC+HMAC-SHA256)"));
    }

    // Standard Electrum password-based AES-256-CBC:
    // key = SHA256(SHA256(password)), decoded = IV[16] || AES-256-CBC-PKCS7(key, IV, plaintext)
    if decoded.len() < 32 || (decoded.len() - 16) % 16 != 0 {
        return Err(CryptoError::PaddingError);
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&decoded[0..16]);
    let ciphertext = &decoded[16..];

    let key = sha256d(password.as_bytes());
    let pt = aes_256_cbc_decrypt_pkcs7(&key, &iv, ciphertext)?;
    let text = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::PaddingError)?;
    let ztext = Zeroizing::new(text);
    if !validate_decrypted_text(&ztext, kind) {
        return Err(CryptoError::PaddingError);
    }
    Ok((ztext, "SHA256d+AES-256-CBC"))
}

fn looks_like_plaintext_xprv(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "xprv", "yprv", "zprv", "Yprv", "Zprv", "tprv", "uprv", "vprv", "Uprv", "Vprv", "Ltpv",
        "Mtpv",
    ];
    PREFIXES.iter().any(|p| s.starts_with(p))
}

fn looks_like_bie1_field(s: &str) -> bool {
    decode_base64_stripped(s).is_some_and(|b| b.len() >= BIE1_MIN_BYTES && &b[0..4] == BIE1_MAGIC)
}

/// Analyze and optionally decrypt an Electrum JSON wallet document.
pub fn recover_electrum_json(
    value: &Value,
    password: Option<&str>,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, ElectrumParseError> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ElectrumParseError::Cancelled);
    }
    if !is_electrum_json(value) {
        return Err(ElectrumParseError::NotElectrum);
    }
    let obj = value.as_object().ok_or(ElectrumParseError::NotElectrum)?;

    let wallet_type = obj
        .get("wallet_type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
        .map(str::to_owned);
    let seed_version = obj.get("seed_version").and_then(Value::as_u64);
    let use_encryption = obj
        .get("use_encryption")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut addresses = Vec::new();
    let mut xpubs = Vec::new();
    let mut records_seen = 1u64;

    // Collect addresses from `addresses` (object with receiving/change or flat array)
    if let Some(addr_val) = obj.get("addresses") {
        match addr_val {
            Value::Object(addr_map) => {
                for key in ["receiving", "change"] {
                    if let Some(arr) = addr_map.get(key).and_then(Value::as_array) {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                records_seen += 1;
                                push_unique_bounded(&mut addresses, s.to_owned(), MAX_ADDRESSES);
                            }
                        }
                    }
                }
                for (k, v) in addr_map {
                    if k != "receiving" && k != "change" {
                        if let Some(arr) = v.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    records_seen += 1;
                                    push_unique_bounded(
                                        &mut addresses,
                                        s.to_owned(),
                                        MAX_ADDRESSES,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        records_seen += 1;
                        push_unique_bounded(&mut addresses, s.to_owned(), MAX_ADDRESSES);
                    }
                }
            }
            _ => {}
        }
    }

    // Collect addresses from `addr_history` keys if present
    if let Some(hist) = obj.get("addr_history").and_then(Value::as_object) {
        for addr in hist.keys() {
            records_seen += 1;
            push_unique_bounded(&mut addresses, addr.clone(), MAX_ADDRESSES);
        }
    }

    // Collect non-secret labels (bounded)
    let mut labels_out = Map::new();
    if let Some(labels) = obj.get("labels").and_then(Value::as_object) {
        for (k, v) in labels.iter().take(MAX_LABELS) {
            if let Some(label_str) = v.as_str() {
                records_seen += 1;
                labels_out.insert(k.clone(), json!(label_str));
            }
        }
    }

    // Gather keystore objects (`keystore` plus multisig `x1/`, `x2/`, ...)
    let mut keystores: Vec<&Map<String, Value>> = Vec::new();
    if let Some(ks) = obj.get("keystore").and_then(Value::as_object) {
        keystores.push(ks);
    }
    let mut cosigner_keys: Vec<&String> = obj
        .keys()
        .filter(|k| {
            k.starts_with('x')
                && k.ends_with('/')
                && k.len() >= 3
                && k[1..k.len() - 1].bytes().all(|b| b.is_ascii_digit())
        })
        .collect();
    cosigner_keys.sort();
    for ck in cosigner_keys {
        if let Some(ks) = obj.get(ck).and_then(Value::as_object) {
            keystores.push(ks);
        }
    }

    let mut keystore_types = Vec::new();
    let mut raw_seeds: Vec<String> = Vec::new();
    let mut raw_xprvs: Vec<String> = Vec::new();
    let mut raw_keypair_privs: Vec<String> = Vec::new();

    if let Some(top_seed) = obj
        .get("seed")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        raw_seeds.push(top_seed.to_owned());
    }
    if let Some(mpk) = obj.get("master_public_keys").and_then(Value::as_object) {
        for val in mpk.values() {
            if let Some(s) = val.as_str() {
                push_unique_bounded(&mut xpubs, s.to_owned(), MAX_XPUBS);
            }
        }
    }

    for ks in &keystores {
        records_seen += 1;
        if let Some(kt) = ks.get("type").and_then(Value::as_str) {
            push_unique_bounded(&mut keystore_types, kt.to_owned(), 16);
        }
        if let Some(xp) = ks.get("xpub").and_then(Value::as_str) {
            push_unique_bounded(&mut xpubs, xp.to_owned(), MAX_XPUBS);
        }
        if let Some(s) = ks
            .get("seed")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            raw_seeds.push(s.to_owned());
        }
        if let Some(xprv) = ks
            .get("xprv")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            raw_xprvs.push(xprv.to_owned());
        }
        if let Some(keypairs) = ks.get("keypairs").and_then(Value::as_object) {
            for (addr_or_pub, priv_val) in keypairs {
                records_seen += 1;
                push_unique_bounded(&mut addresses, addr_or_pub.clone(), MAX_ADDRESSES);
                if let Some(pk) = priv_val.as_str().filter(|s| !s.is_empty()) {
                    raw_keypair_privs.push(pk.to_owned());
                }
            }
        }
    }

    let mut extra_metadata = Map::new();
    if let Some(wt) = wallet_type {
        extra_metadata.insert("wallet_type".into(), json!(wt));
    }
    if let Some(sv) = seed_version {
        extra_metadata.insert("seed_version".into(), json!(sv));
    }
    extra_metadata.insert("use_encryption".into(), json!(use_encryption));
    if !keystore_types.is_empty() {
        extra_metadata.insert("keystore_types".into(), json!(keystore_types));
    }
    if !labels_out.is_empty() {
        extra_metadata.insert("labels".into(), Value::Object(labels_out));
    }

    // Determine whether secret fields are encrypted
    let any_field_bie1 = raw_seeds.iter().any(|s| looks_like_bie1_field(s))
        || raw_xprvs.iter().any(|s| looks_like_bie1_field(s))
        || raw_keypair_privs.iter().any(|s| looks_like_bie1_field(s));
    let fields_encrypted = use_encryption || any_field_bie1;

    let secret_item_count =
        (raw_seeds.len() + raw_xprvs.len() + raw_keypair_privs.len()) as u64;

    if !fields_encrypted {
        let seed_phrase = raw_seeds.into_iter().next().map(Zeroizing::new);
        let private_key = raw_xprvs
            .into_iter()
            .next()
            .or_else(|| raw_keypair_privs.into_iter().next())
            .map(Zeroizing::new);
        let operation = if seed_phrase.is_some() || private_key.is_some() {
            "offline plaintext Electrum wallet extraction"
        } else {
            "offline watch-only Electrum wallet metadata extraction"
        };
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Electrum",
            decryption_status: "plaintext",
            operation,
            wallet_id: None,
            addresses,
            xpubs,
            seed_phrase,
            private_key,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: 0,
            kdf_summary: None,
            extra_metadata,
            warnings: Vec::new(),
            records_seen,
        });
    }

    let default_kdf = if any_field_bie1 {
        "BIE1-ECIES(SHA256d+secp256k1+AES-128-CBC+HMAC-SHA256)"
    } else {
        "SHA256d+AES-256-CBC"
    };

    let Some(pass) = password else {
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Electrum",
            decryption_status: "locked",
            operation: "offline Electrum wallet metadata extraction (password required)",
            wallet_id: None,
            addresses,
            xpubs,
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: secret_item_count,
            kdf_summary: Some(default_kdf.to_owned()),
            extra_metadata,
            warnings: Vec::new(),
            records_seen,
        });
    };

    let mut decrypted_seed: Option<Zeroizing<String>> = None;
    let mut decrypted_priv: Option<Zeroizing<String>> = None;
    let mut kdf_used = default_kdf;
    let mut fail_code: Option<&'static str> = None;
    let mut fail_msg: Option<&'static str> = None;

    for raw in &raw_seeds {
        match decrypt_electrum_field(raw, pass, FieldKind::Seed) {
            Ok((pt, kdf_name)) => {
                kdf_used = kdf_name;
                if decrypted_seed.is_none() {
                    decrypted_seed = Some(pt);
                }
            }
            Err(CryptoError::AuthenticationFailed) => {
                fail_code = Some("MAC_VERIFICATION_FAILED");
                fail_msg = Some("Electrum encrypted seed MAC verification failed");
                break;
            }
            Err(_) => {
                fail_code = Some("DECRYPTION_FAILED");
                fail_msg = Some("Electrum encrypted seed decryption failed (wrong password or invalid padding)");
                break;
            }
        }
    }

    if fail_code.is_none() {
        for raw in &raw_xprvs {
            if looks_like_plaintext_xprv(raw) {
                if decrypted_priv.is_none() {
                    decrypted_priv = Some(Zeroizing::new(raw.clone()));
                }
                continue;
            }
            match decrypt_electrum_field(raw, pass, FieldKind::XprvOrKey) {
                Ok((pt, kdf_name)) => {
                    kdf_used = kdf_name;
                    if decrypted_priv.is_none() {
                        decrypted_priv = Some(pt);
                    }
                }
                Err(CryptoError::AuthenticationFailed) => {
                    fail_code = Some("MAC_VERIFICATION_FAILED");
                    fail_msg = Some("Electrum encrypted xprv MAC verification failed");
                    break;
                }
                Err(_) => {
                    fail_code = Some("DECRYPTION_FAILED");
                    fail_msg = Some("Electrum encrypted xprv decryption failed (wrong password or invalid padding)");
                    break;
                }
            }
        }
    }

    if fail_code.is_none() && decrypted_priv.is_none() {
        for raw in &raw_keypair_privs {
            match decrypt_electrum_field(raw, pass, FieldKind::XprvOrKey) {
                Ok((pt, kdf_name)) => {
                    kdf_used = kdf_name;
                    if decrypted_priv.is_none() {
                        decrypted_priv = Some(pt);
                    }
                }
                Err(CryptoError::AuthenticationFailed) => {
                    fail_code = Some("MAC_VERIFICATION_FAILED");
                    fail_msg = Some("Electrum encrypted keypair MAC verification failed");
                    break;
                }
                Err(_) => {
                    fail_code = Some("DECRYPTION_FAILED");
                    fail_msg = Some("Electrum encrypted keypair decryption failed");
                    break;
                }
            }
        }
    }

    // Fail closed if any encrypted secret failed to authenticate/decrypt!
    if let (Some(code), Some(msg)) = (fail_code, fail_msg) {
        return Ok(WalletRecoveryOutcome {
            wallet_app: "Electrum",
            decryption_status: "wrong_password",
            operation: "offline Electrum wallet metadata extraction (decryption failed)",
            wallet_id: None,
            addresses,
            xpubs,
            seed_phrase: None,
            private_key: None,
            master_key_hex: None,
            entropy_hex: None,
            encrypted_key_count: secret_item_count,
            kdf_summary: Some(kdf_used.to_owned()),
            extra_metadata,
            warnings: vec![Warning {
                code: code.into(),
                message: msg.into(),
            }],
            records_seen,
        });
    }

    let status = if decrypted_seed.is_some() || decrypted_priv.is_some() {
        "decrypted"
    } else {
        "plaintext"
    };

    Ok(WalletRecoveryOutcome {
        wallet_app: "Electrum",
        decryption_status: status,
        operation: "offline Electrum wallet decryption",
        wallet_id: None,
        addresses,
        xpubs,
        seed_phrase: decrypted_seed,
        private_key: decrypted_priv,
        master_key_hex: None,
        entropy_hex: None,
        encrypted_key_count: secret_item_count,
        kdf_summary: Some(kdf_used.to_owned()),
        extra_metadata,
        warnings: Vec::new(),
        records_seen,
    })
}
