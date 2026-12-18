//! Pure-Rust PEM PKCS#1 / SEC1 / PKCS#8 private key metadata parser.
//!
//! Identifies format, encryption state (`Proc-Type: 4,ENCRYPTED` / `ENCRYPTED PRIVATE KEY`),
//! cipher metadata, and SHA-256 fingerprint of the DER body without emitting key material.

use crate::openssh::{PassphraseStatus, ssh_fingerprint_sha256};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PemError {
    #[error("PEM private key file is malformed")]
    Malformed,
    #[error("PEM label is not a supported private key format")]
    UnsupportedFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemKeyRecord {
    pub key_format: &'static str,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub encrypted: bool,
    pub cipher: Option<String>,
    pub kdf: Option<String>,
    pub passphrase_status: PassphraseStatus,
}

const PEM_SPECS: &[(&str, &str, &str, &str)] = &[
    (
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----END RSA PRIVATE KEY-----",
        "pem-pkcs1-rsa",
        "rsa",
    ),
    (
        "-----BEGIN EC PRIVATE KEY-----",
        "-----END EC PRIVATE KEY-----",
        "pem-sec1-ec",
        "ec",
    ),
    (
        "-----BEGIN DSA PRIVATE KEY-----",
        "-----END DSA PRIVATE KEY-----",
        "pem-pkcs1-dsa",
        "dsa",
    ),
    (
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "pem-pkcs8",
        "pkcs8",
    ),
    (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----END ENCRYPTED PRIVATE KEY-----",
        "pem-pkcs8-encrypted",
        "pkcs8-encrypted",
    ),
];

/// Returns `true` if `data` appears to contain a supported PEM PKCS#1/SEC1/PKCS#8 private key block.
pub fn looks_like_pem_private_key(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    PEM_SPECS.iter().any(|(begin, _, _, _)| text.contains(begin))
}

/// Parse a PEM PKCS#1 / SEC1 / PKCS#8 private key file into metadata only.
pub fn parse_pem_private_key(data: &[u8]) -> Result<PemKeyRecord, PemError> {
    let text = std::str::from_utf8(data).map_err(|_| PemError::Malformed)?;

    let (begin, end, key_format, default_type) = PEM_SPECS
        .iter()
        .copied()
        .find(|(b, _, _, _)| text.contains(b))
        .ok_or(PemError::UnsupportedFormat)?;

    let mut in_block = false;
    let mut found_end = false;
    let mut in_headers = true;
    let mut proc_type_encrypted = false;
    let mut dek_cipher: Option<String> = None;
    let mut b64 = Zeroizing::new(String::new());

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == begin {
                in_block = true;
            }
            continue;
        }
        if line == end {
            found_end = true;
            break;
        }
        if line.is_empty() {
            in_headers = false;
            continue;
        }
        if in_headers && line.contains(':') {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("Proc-Type")
                    && val.to_ascii_uppercase().contains("ENCRYPTED")
                {
                    proc_type_encrypted = true;
                } else if key.eq_ignore_ascii_case("DEK-Info") {
                    let cipher_name = val.split(',').next().unwrap_or("").trim();
                    if !cipher_name.is_empty()
                        && cipher_name.len() <= 64
                        && !cipher_name.chars().any(char::is_control)
                    {
                        dek_cipher = Some(cipher_name.to_ascii_lowercase());
                    }
                }
            }
            continue;
        }
        in_headers = false;
        b64.push_str(line);
    }

    if !in_block || !found_end || b64.is_empty() {
        return Err(PemError::Malformed);
    }

    let der = Zeroizing::new(
        BASE64_STD
            .decode(b64.as_bytes())
            .map_err(|_| PemError::Malformed)?,
    );
    if der.is_empty() {
        return Err(PemError::Malformed);
    }

    let fingerprint_sha256 = ssh_fingerprint_sha256(&der);

    let is_pkcs8_encrypted = key_format == "pem-pkcs8-encrypted";
    let encrypted = is_pkcs8_encrypted || proc_type_encrypted || dek_cipher.is_some();

    let (key_type, cipher, kdf) = if is_pkcs8_encrypted {
        let pbes = detect_pkcs8_encrypted_kdf(&der);
        (
            default_type.to_owned(),
            Some(pbes.0.to_owned()),
            Some(pbes.1.to_owned()),
        )
    } else if key_format == "pem-pkcs8" {
        let detected = detect_pkcs8_key_type(&der).unwrap_or(default_type);
        (detected.to_owned(), None, None)
    } else if encrypted {
        (
            default_type.to_owned(),
            dek_cipher.or_else(|| Some("pem-legacy-encrypted".to_owned())),
            Some("evp-bytes-to-key-md5".to_owned()),
        )
    } else {
        (default_type.to_owned(), None, None)
    };

    let passphrase_status = if encrypted {
        PassphraseStatus::SecretRequired
    } else {
        PassphraseStatus::Unencrypted
    };

    Ok(PemKeyRecord {
        key_format,
        key_type,
        fingerprint_sha256,
        encrypted,
        cipher,
        kdf,
        passphrase_status,
    })
}

fn read_der_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let len_byte = *buf.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = buf.get(2..2 + count)?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    let value = buf.get(hdr_len..end)?;
    let rest = buf.get(end..)?;
    Some((tag, value, rest))
}

fn detect_pkcs8_key_type(der: &[u8]) -> Option<&'static str> {
    // PrivateKeyInfo ::= SEQUENCE { version INTEGER, privateKeyAlgorithm AlgorithmIdentifier, ... }
    let (tag, seq, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (v_tag, _, rest) = read_der_tlv(seq)?;
    if v_tag != 0x02 {
        return None;
    }
    let (alg_tag, alg_seq, _) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid, _) = read_der_tlv(alg_seq)?;
    if oid_tag != 0x06 {
        return None;
    }
    match oid {
        // 1.2.840.113549.1.1.1 (rsaEncryption)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => Some("rsa"),
        // 1.2.840.10045.2.1 (id-ecPublicKey)
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => Some("ec"),
        // 1.3.101.112 (id-Ed25519)
        [0x2b, 0x65, 0x70] => Some("ed25519"),
        // 1.3.101.113 (id-Ed448)
        [0x2b, 0x65, 0x71] => Some("ed448"),
        // 1.2.840.10040.4.1 (id-dsa)
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01] => Some("dsa"),
        _ => None,
    }
}

fn detect_pkcs8_encrypted_kdf(der: &[u8]) -> (&'static str, &'static str) {
    // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
    if let Some((0x30, seq, _)) = read_der_tlv(der)
        && let Some((0x30, alg_seq, _)) = read_der_tlv(seq)
        && let Some((0x06, oid, _)) = read_der_tlv(alg_seq)
    {
        // 1.2.840.113549.1.5.13 (id-PBES2)
        if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d] {
            return ("pbes2", "pkcs8-pbes2");
        }
        // 1.2.840.113549.1.12.1.* (PKCS#12 PBE)
        if oid.starts_with(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01]) {
            return ("pbes1-pkcs12", "pkcs12-pbe");
        }
    }
    ("pkcs8-encrypted", "pkcs8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pkcs8_unencrypted_ed25519_and_encrypted_pbes2() {
        // Minimal valid DER PrivateKeyInfo with Ed25519 OID (1.3.101.112)
        let der_ed25519: &[u8] = &[
            0x30, 0x0e, // SEQUENCE
            0x02, 0x01, 0x00, // INTEGER 0
            0x30, 0x05, // SEQUENCE AlgorithmIdentifier
            0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112
            0x04, 0x02, 0x04, 0x00, // dummy privateKey octet string
        ];
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64_STD.encode(der_ed25519)
        );
        let rec = parse_pem_private_key(pem.as_bytes()).unwrap();
        assert_eq!(rec.key_format, "pem-pkcs8");
        assert_eq!(rec.key_type, "ed25519");
        assert!(!rec.encrypted);
        assert_eq!(rec.passphrase_status, PassphraseStatus::Unencrypted);
        assert_eq!(rec.fingerprint_sha256, ssh_fingerprint_sha256(der_ed25519));

        // Minimal EncryptedPrivateKeyInfo with PBES2 OID (1.2.840.113549.1.5.13)
        let der_enc: &[u8] = &[
            0x30, 0x11, // SEQUENCE
            0x30, 0x0b, // AlgorithmIdentifier
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, // PBES2 OID
            0x04, 0x02, 0xde, 0xad, // encryptedData
        ];
        let enc_pem = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
            BASE64_STD.encode(der_enc)
        );
        let rec_enc = parse_pem_private_key(enc_pem.as_bytes()).unwrap();
        assert_eq!(rec_enc.key_format, "pem-pkcs8-encrypted");
        assert!(rec_enc.encrypted);
        assert_eq!(rec_enc.cipher.as_deref(), Some("pbes2"));
        assert_eq!(rec_enc.kdf.as_deref(), Some("pkcs8-pbes2"));
        assert_eq!(rec_enc.passphrase_status, PassphraseStatus::SecretRequired);
    }

    #[test]
    fn parses_legacy_encrypted_pkcs1_rsa() {
        let dummy_der = [0x30u8, 0x04, 0x02, 0x02, 0x01, 0x02];
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n\
             Proc-Type: 4,ENCRYPTED\n\
             DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\
             \n\
             {}\n\
             -----END RSA PRIVATE KEY-----\n",
            BASE64_STD.encode(dummy_der)
        );
        let rec = parse_pem_private_key(pem.as_bytes()).unwrap();
        assert_eq!(rec.key_format, "pem-pkcs1-rsa");
        assert_eq!(rec.key_type, "rsa");
        assert!(rec.encrypted);
        assert_eq!(rec.cipher.as_deref(), Some("aes-128-cbc"));
        assert_eq!(rec.kdf.as_deref(), Some("evp-bytes-to-key-md5"));
        assert_eq!(rec.passphrase_status, PassphraseStatus::SecretRequired);
    }
}
