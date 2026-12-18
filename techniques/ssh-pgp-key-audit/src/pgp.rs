//! Pure-Rust OpenPGP RFC 4880 secret keyring (`secring.gpg`, `*.gpg`, `*.asc`) parser.
//!
//! Parses old-format and new-format OpenPGP packets for Secret-Key (tag 5),
//! Secret-Subkey (tag 7), and User ID (tag 13) packets. Computes exact RFC 4880 v4
//! key fingerprints (`SHA1(0x99 || u16_be(len) || pub_body)`), formats creation
//! timestamps as RFC 3339 UTC, and detects S2K encryption without emitting secret material.

use crate::openssh::PassphraseStatus;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD},
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use zeroize::Zeroizing;

pub const BEGIN_PGP_PRIVATE_KEY: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
pub const END_PGP_PRIVATE_KEY: &str = "-----END PGP PRIVATE KEY BLOCK-----";

const MAX_PACKETS: usize = 4096;
const MAX_KEYS: usize = 1024;
const MAX_USER_IDS_PER_KEY: usize = 64;
const MAX_PARTIAL_CHUNKS: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PgpError {
    #[error("OpenPGP keyring or key block is malformed")]
    Malformed,
    #[error("OpenPGP key version or algorithm is unsupported")]
    UnsupportedFormat,
    #[error("no OpenPGP secret keys found in input")]
    NoSecretKeys,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgpKeyRecord {
    pub is_subkey: bool,
    pub pgp_version: u8,
    pub key_type: String,
    pub pgp_fingerprint: String,
    pub pgp_key_id: String,
    pub fingerprint_sha256: String,
    pub primary_fingerprint: Option<String>,
    pub created_at: String,
    pub user_ids: Vec<String>,
    pub encrypted: bool,
    pub cipher: Option<String>,
    pub kdf: Option<String>,
    pub passphrase_status: PassphraseStatus,
}

/// Returns `true` if `data` appears to be an ASCII-armored OpenPGP private key block.
pub fn looks_like_pgp_armor(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    text.contains(BEGIN_PGP_PRIVATE_KEY)
}

/// Returns `true` if `data` starts with a plausible RFC 4880 binary packet header
/// for a Secret-Key (tag 5), Secret-Subkey (tag 7), Public-Key (tag 6), or Signature (tag 2).
pub fn looks_like_pgp_binary(data: &[u8]) -> bool {
    let Some(&first) = data.first() else {
        return false;
    };
    if first & 0x80 == 0 {
        return false;
    }
    let tag = if first & 0x40 != 0 {
        first & 0x3f
    } else {
        (first >> 2) & 0x0f
    };
    matches!(tag, 5 | 6 | 7)
}

/// Parse an OpenPGP binary keyring (`secring.gpg` / `*.gpg`) or ASCII-armored private key (`*.asc`).
pub fn parse_pgp_secret_keyring(
    data: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<PgpKeyRecord>, PgpError> {
    check_cancelled(cancelled)?;
    if looks_like_pgp_armor(data) {
        let text = std::str::from_utf8(data).map_err(|_| PgpError::Malformed)?;
        let binary = decode_pgp_armor(text)?;
        parse_pgp_packets(&binary, cancelled)
    } else {
        parse_pgp_packets(data, cancelled)
    }
}

fn decode_pgp_armor(text: &str) -> Result<Zeroizing<Vec<u8>>, PgpError> {
    let mut in_block = false;
    let mut in_headers = true;
    let mut found_end = false;
    let mut b64 = Zeroizing::new(String::new());

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == BEGIN_PGP_PRIVATE_KEY {
                in_block = true;
            }
            continue;
        }
        if line == END_PGP_PRIVATE_KEY {
            found_end = true;
            break;
        }
        if in_headers {
            if line.is_empty() {
                in_headers = false;
            }
            continue;
        }
        // RFC 4880 CRC24 checksum line begins with '='
        if line.starts_with('=') {
            continue;
        }
        if !line.is_empty() {
            b64.push_str(line);
        }
    }

    if !in_block || !found_end || b64.is_empty() {
        return Err(PgpError::Malformed);
    }
    let decoded = BASE64_STD
        .decode(b64.as_bytes())
        .map_err(|_| PgpError::Malformed)?;
    Ok(Zeroizing::new(decoded))
}

fn parse_pgp_packets(
    stream: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<PgpKeyRecord>, PgpError> {
    let mut pos = 0usize;
    let mut packet_count = 0usize;
    let mut records: Vec<PgpKeyRecord> = Vec::new();
    let mut current_primary_idx: Option<usize> = None;

    while pos < stream.len() {
        check_cancelled(cancelled)?;
        packet_count += 1;
        if packet_count > MAX_PACKETS {
            return Err(PgpError::Malformed);
        }

        let (tag, body, next_pos) = read_packet(stream, pos)?;
        pos = next_pos;

        match tag {
            5 => {
                // Secret-Key (primary)
                if records.len() >= MAX_KEYS {
                    return Err(PgpError::Malformed);
                }
                let rec = parse_secret_key_packet(&body, false, None)?;
                current_primary_idx = Some(records.len());
                records.push(rec);
            }
            7 => {
                // Secret-Subkey
                if records.len() >= MAX_KEYS {
                    return Err(PgpError::Malformed);
                }
                let primary_fp = current_primary_idx.map(|i| records[i].pgp_fingerprint.clone());
                let mut rec = parse_secret_key_packet(&body, true, primary_fp)?;
                if let Some(pidx) = current_primary_idx {
                    rec.user_ids = records[pidx].user_ids.clone();
                }
                records.push(rec);
            }
            13 => {
                // User ID packet
                if let Some(pidx) = current_primary_idx
                    && records[pidx].user_ids.len() < MAX_USER_IDS_PER_KEY
                {
                    let uid = String::from_utf8_lossy(&body)
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(512)
                        .collect::<String>();
                    let uid = uid.trim().to_owned();
                    if !uid.is_empty() && !records[pidx].user_ids.contains(&uid) {
                        records[pidx].user_ids.push(uid.clone());
                        // Propagate to any subkeys already attached to this primary key
                        let primary_fp = records[pidx].pgp_fingerprint.clone();
                        for sub in records.iter_mut().skip(pidx + 1) {
                            if sub.primary_fingerprint.as_deref() == Some(primary_fp.as_str())
                                && !sub.user_ids.contains(&uid)
                            {
                                sub.user_ids.push(uid.clone());
                            }
                        }
                    }
                }
            }
            _ => {
                // Ignore signatures (2), trust (12), public keys (6/14), user attributes (17), etc.
            }
        }
    }

    if records.is_empty() {
        return Err(PgpError::NoSecretKeys);
    }
    Ok(records)
}

fn read_packet(stream: &[u8], start: usize) -> Result<(u8, Zeroizing<Vec<u8>>, usize), PgpError> {
    let header = *stream.get(start).ok_or(PgpError::Malformed)?;
    if header & 0x80 == 0 {
        return Err(PgpError::Malformed);
    }

    let mut pos = start + 1;
    if header & 0x40 != 0 {
        // New format packet (RFC 4880 Section 4.2.2)
        let tag = header & 0x3f;
        let mut body = Zeroizing::new(Vec::new());
        let mut chunks = 0usize;
        loop {
            chunks += 1;
            if chunks > MAX_PARTIAL_CHUNKS {
                return Err(PgpError::Malformed);
            }
            let b0 = *stream.get(pos).ok_or(PgpError::Malformed)?;
            pos += 1;
            if b0 < 192 {
                let len = b0 as usize;
                let end = pos.checked_add(len).ok_or(PgpError::Malformed)?;
                let slice = stream.get(pos..end).ok_or(PgpError::Malformed)?;
                body.extend_from_slice(slice);
                pos = end;
                break;
            } else if b0 <= 223 {
                let b1 = *stream.get(pos).ok_or(PgpError::Malformed)?;
                pos += 1;
                let len = (((b0 as usize) - 192) << 8) + (b1 as usize) + 192;
                let end = pos.checked_add(len).ok_or(PgpError::Malformed)?;
                let slice = stream.get(pos..end).ok_or(PgpError::Malformed)?;
                body.extend_from_slice(slice);
                pos = end;
                break;
            } else if b0 == 255 {
                let len_bytes = stream.get(pos..pos + 4).ok_or(PgpError::Malformed)?;
                pos += 4;
                let len = u32::from_be_bytes([
                    len_bytes[0],
                    len_bytes[1],
                    len_bytes[2],
                    len_bytes[3],
                ]) as usize;
                let end = pos.checked_add(len).ok_or(PgpError::Malformed)?;
                let slice = stream.get(pos..end).ok_or(PgpError::Malformed)?;
                body.extend_from_slice(slice);
                pos = end;
                break;
            } else {
                // Partial body length: 1 << (b0 & 0x1f)
                let shift = (b0 & 0x1f) as u32;
                let len = 1usize.checked_shl(shift).ok_or(PgpError::Malformed)?;
                let end = pos.checked_add(len).ok_or(PgpError::Malformed)?;
                let slice = stream.get(pos..end).ok_or(PgpError::Malformed)?;
                body.extend_from_slice(slice);
                pos = end;
            }
        }
        Ok((tag, body, pos))
    } else {
        // Old format packet (RFC 4880 Section 4.2.1)
        let tag = (header >> 2) & 0x0f;
        let len_type = header & 0x03;
        let len = match len_type {
            0 => {
                let b = *stream.get(pos).ok_or(PgpError::Malformed)?;
                pos += 1;
                b as usize
            }
            1 => {
                let s = stream.get(pos..pos + 2).ok_or(PgpError::Malformed)?;
                pos += 2;
                u16::from_be_bytes([s[0], s[1]]) as usize
            }
            2 => {
                let s = stream.get(pos..pos + 4).ok_or(PgpError::Malformed)?;
                pos += 4;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            }
            3 => stream.len().saturating_sub(pos),
            _ => unreachable!(),
        };
        let end = pos.checked_add(len).ok_or(PgpError::Malformed)?;
        let slice = stream.get(pos..end).ok_or(PgpError::Malformed)?;
        Ok((tag, Zeroizing::new(slice.to_vec()), end))
    }
}

fn parse_secret_key_packet(
    body: &[u8],
    is_subkey: bool,
    primary_fingerprint: Option<String>,
) -> Result<PgpKeyRecord, PgpError> {
    if body.len() < 7 {
        return Err(PgpError::Malformed);
    }
    let version = body[0];
    let (created_ts, algo_id, mut pos) = match version {
        4 => {
            let ts = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
            let algo = body[5];
            (ts, algo, 6usize)
        }
        2 | 3 => {
            if body.len() < 9 {
                return Err(PgpError::Malformed);
            }
            let ts = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
            // bytes 5..7 are validity days in v2/v3
            let algo = body[7];
            (ts, algo, 8usize)
        }
        _ => return Err(PgpError::UnsupportedFormat),
    };

    let key_type = match algo_id {
        1..=3 => {
            // RSA: n, e
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            "RSA"
        }
        16 | 20 => {
            // ElGamal: p, g, y
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            "ElGamal"
        }
        17 => {
            // DSA: p, q, g, y
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            pos = skip_mpi(body, pos)?;
            "DSA"
        }
        18 => {
            // ECDH: OID, MPI(Q), KDF params
            pos = skip_len_prefixed_u8(body, pos)?;
            pos = skip_mpi(body, pos)?;
            pos = skip_len_prefixed_u8(body, pos)?;
            "ECDH"
        }
        19 => {
            // ECDSA: OID, MPI(Q)
            pos = skip_len_prefixed_u8(body, pos)?;
            pos = skip_mpi(body, pos)?;
            "ECDSA"
        }
        22 => {
            // EdDSA: OID, MPI(Q)
            pos = skip_len_prefixed_u8(body, pos)?;
            pos = skip_mpi(body, pos)?;
            "EdDSA"
        }
        25 => {
            // RFC 9580 X25519 (32 bytes)
            pos = pos.checked_add(32).ok_or(PgpError::Malformed)?;
            if pos > body.len() {
                return Err(PgpError::Malformed);
            }
            "X25519"
        }
        27 => {
            // RFC 9580 Ed25519 (32 bytes)
            pos = pos.checked_add(32).ok_or(PgpError::Malformed)?;
            if pos > body.len() {
                return Err(PgpError::Malformed);
            }
            "Ed25519"
        }
        _ => return Err(PgpError::UnsupportedFormat),
    };

    let pub_body = &body[..pos];
    let pub_len_u16 = u16::try_from(pub_body.len()).map_err(|_| PgpError::Malformed)?;

    // RFC 4880 Section 12.2 v4 key fingerprint: SHA1(0x99 || u16_be(len) || pub_body)
    let mut sha1 = Sha1::new();
    sha1.update([0x99u8]);
    sha1.update(pub_len_u16.to_be_bytes());
    sha1.update(pub_body);
    let fp_sha1 = sha1.finalize();
    let pgp_fingerprint = hex::encode_upper(fp_sha1);
    let pgp_key_id = pgp_fingerprint[24..].to_owned();

    let mut sha256 = Sha256::new();
    sha256.update([0x99u8]);
    sha256.update(pub_len_u16.to_be_bytes());
    sha256.update(pub_body);
    let fingerprint_sha256 = format!("SHA256:{}", BASE64_NO_PAD.encode(sha256.finalize()));

    // S2K usage octet immediately follows public key material
    let s2k_usage = *body.get(pos).ok_or(PgpError::Malformed)?;
    let (encrypted, cipher, kdf, passphrase_status) = match s2k_usage {
        0 => (false, None, None, PassphraseStatus::Unencrypted),
        254 | 255 => {
            let sym_algo = *body.get(pos + 1).ok_or(PgpError::Malformed)?;
            let s2k_type = *body.get(pos + 2).ok_or(PgpError::Malformed)?;
            let cipher_name = pgp_sym_algo_name(sym_algo).to_owned();
            let kdf_name = match s2k_type {
                0 => "pgp-s2k-simple",
                1 => "pgp-s2k-salted",
                3 => "pgp-s2k-iterated-salted",
                4 => "pgp-s2k-argon2",
                101 => "pgp-s2k-gnu-dummy",
                _ => "pgp-s2k-unknown",
            }
            .to_owned();
            (
                true,
                Some(cipher_name),
                Some(kdf_name),
                PassphraseStatus::SecretRequired,
            )
        }
        legacy_sym => (
            true,
            Some(pgp_sym_algo_name(legacy_sym).to_owned()),
            Some("pgp-s2k-legacy-md5".to_owned()),
            PassphraseStatus::SecretRequired,
        ),
    };

    Ok(PgpKeyRecord {
        is_subkey,
        pgp_version: version,
        key_type: key_type.to_owned(),
        pgp_fingerprint,
        pgp_key_id,
        fingerprint_sha256,
        primary_fingerprint,
        created_at: unix_seconds_to_rfc3339(created_ts as i64),
        user_ids: Vec::new(),
        encrypted,
        cipher,
        kdf,
        passphrase_status,
    })
}

fn skip_mpi(body: &[u8], pos: usize) -> Result<usize, PgpError> {
    let hdr = body.get(pos..pos + 2).ok_or(PgpError::Malformed)?;
    let bits = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let bytes = bits.div_ceil(8);
    let end = pos
        .checked_add(2)
        .and_then(|p| p.checked_add(bytes))
        .ok_or(PgpError::Malformed)?;
    if end > body.len() {
        return Err(PgpError::Malformed);
    }
    Ok(end)
}

fn skip_len_prefixed_u8(body: &[u8], pos: usize) -> Result<usize, PgpError> {
    let len = *body.get(pos).ok_or(PgpError::Malformed)? as usize;
    if len == 0 || len == 0xff {
        return Err(PgpError::Malformed);
    }
    let end = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(len))
        .ok_or(PgpError::Malformed)?;
    if end > body.len() {
        return Err(PgpError::Malformed);
    }
    Ok(end)
}

fn pgp_sym_algo_name(id: u8) -> &'static str {
    match id {
        0 => "plaintext",
        1 => "idea",
        2 => "tripledes",
        3 => "cast5",
        4 => "blowfish",
        7 => "aes128",
        8 => "aes192",
        9 => "aes256",
        10 => "twofish",
        11 => "camellia128",
        12 => "camellia192",
        13 => "camellia256",
        _ => "unknown",
    }
}

/// Exact UTC RFC 3339 timestamp formatting using Howard Hinnant's civil-from-days algorithm.
pub fn unix_seconds_to_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn check_cancelled(c: &AtomicBool) -> Result<(), PgpError> {
    if c.load(Ordering::Relaxed) {
        Err(PgpError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_old_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if body.len() < 256 {
            out.push(0x80 | (tag << 2));
            out.push(body.len() as u8);
        } else {
            out.push(0x80 | (tag << 2) | 1);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn encode_new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0xC0 | (tag & 0x3f));
        assert!(body.len() < 192);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
        out
    }

    fn push_mpi(out: &mut Vec<u8>, bytes: &[u8]) {
        assert!(!bytes.is_empty());
        let leading = bytes[0].leading_zeros() as usize;
        let bits = (bytes.len() * 8 - leading) as u16;
        out.extend_from_slice(&bits.to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn build_v4_eddsa_secret_body(created: u32, encrypted: bool) -> (Vec<u8>, Vec<u8>) {
        let mut body = Vec::new();
        body.push(4); // v4
        body.extend_from_slice(&created.to_be_bytes());
        body.push(22); // EdDSA
        // Ed25519 OID: 1.3.6.1.4.1.11591.15.1 (9 bytes)
        let oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
        body.push(oid.len() as u8);
        body.extend_from_slice(&oid);
        // Public point Q: 0x40 || 32-byte key
        let mut q = vec![0x40u8];
        q.extend_from_slice(&[0x55u8; 32]);
        push_mpi(&mut body, &q);
        let pub_body = body.clone();

        if encrypted {
            body.push(254); // S2K with SHA-1 check
            body.push(9); // AES-256
            body.push(3); // Iterated and salted S2K
            body.push(8); // SHA-256
            body.extend_from_slice(&[0xAAu8; 8]); // salt
            body.push(0x60); // count
            body.extend_from_slice(&[0xBBu8; 16]); // IV
            body.extend_from_slice(&[0xCCu8; 32]); // encrypted secret
        } else {
            body.push(0); // unencrypted
            push_mpi(&mut body, &[0x11u8; 32]); // secret scalar
            body.extend_from_slice(&[0x00, 0x00]); // checksum
        }
        (body, pub_body)
    }

    #[test]
    fn utc_rfc3339_conversion_is_exact() {
        assert_eq!(unix_seconds_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_seconds_to_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_seconds_to_rfc3339(1_705_320_000), "2024-01-15T12:00:00Z");
    }

    #[test]
    fn parses_binary_secring_with_primary_userid_and_subkey() {
        let cancelled = AtomicBool::new(false);
        let (primary_body, primary_pub) = build_v4_eddsa_secret_body(1_705_320_000, true);
        let (subkey_body, _) = build_v4_eddsa_secret_body(1_705_320_060, false);

        let mut keyring = Vec::new();
        keyring.extend_from_slice(&encode_old_packet(5, &primary_body));
        keyring.extend_from_slice(&encode_new_packet(13, b"Alice Example <alice@example.test>"));
        keyring.extend_from_slice(&encode_new_packet(7, &subkey_body));

        let keys = parse_pgp_secret_keyring(&keyring, &cancelled).unwrap();
        assert_eq!(keys.len(), 2);

        let mut expected_sha1 = Sha1::new();
        expected_sha1.update([0x99u8]);
        expected_sha1.update((primary_pub.len() as u16).to_be_bytes());
        expected_sha1.update(&primary_pub);
        let expected_fp = hex::encode_upper(expected_sha1.finalize());

        assert!(!keys[0].is_subkey);
        assert_eq!(keys[0].pgp_version, 4);
        assert_eq!(keys[0].key_type, "EdDSA");
        assert_eq!(keys[0].pgp_fingerprint, expected_fp);
        assert_eq!(keys[0].created_at, "2024-01-15T12:00:00Z");
        assert_eq!(keys[0].user_ids, vec!["Alice Example <alice@example.test>"]);
        assert!(keys[0].encrypted);
        assert_eq!(keys[0].cipher.as_deref(), Some("aes256"));
        assert_eq!(keys[0].kdf.as_deref(), Some("pgp-s2k-iterated-salted"));
        assert_eq!(keys[0].passphrase_status, PassphraseStatus::SecretRequired);

        assert!(keys[1].is_subkey);
        assert_eq!(keys[1].primary_fingerprint.as_deref(), Some(expected_fp.as_str()));
        assert_eq!(keys[1].user_ids, vec!["Alice Example <alice@example.test>"]);
        assert!(!keys[1].encrypted);
        assert_eq!(keys[1].passphrase_status, PassphraseStatus::Unencrypted);

        // Also test ASCII-armored variant
        let armor = format!(
            "{BEGIN_PGP_PRIVATE_KEY}\nVersion: Test\n\n{}\n=AAAA\n{END_PGP_PRIVATE_KEY}\n",
            BASE64_STD.encode(&keyring)
        );
        let armored_keys = parse_pgp_secret_keyring(armor.as_bytes(), &cancelled).unwrap();
        assert_eq!(armored_keys, keys);
    }
}
