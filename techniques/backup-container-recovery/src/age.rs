//! Age (`age-encryption.org/v1`, `*.age`) authenticated offline decryption.
//!
//! Implements:
//! - ASCII header parser (`-> scrypt <b64_salt> <logN>` with `logN <= 20`, `--- <b64_hmac>`)
//! - Pure-Rust scrypt wrapping key derivation (`N = 1 << logN, r = 8, p = 1`)
//! - RFC 8439 ChaCha20-Poly1305 file key unwrap (zero nonce)
//! - Constant-time header HMAC-SHA256 verification (`HKDF-SHA256(file_key, "", "header")`)
//! - Streaming STREAM payload decryption (16B nonce, `HKDF-SHA256(file_key, nonce, "payload")`,
//!   64 KiB chunks with 12-byte chunk counter + final flag `0x01`, ChaCha20-Poly1305)

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD as B64_NO_PAD};
use serde_json::{Map, json};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{
    AGE_MAX_SCRYPT_LOG_N, CryptoError, chacha20_poly1305_open, ct_eq, hkdf_sha256_32, hmac_sha256,
    scrypt_derive,
};
use crate::output::{ContainerReport, OutputSession, strip_extension_leaf};

pub const AGE_HEADER_PREFIX: &[u8] = b"age-encryption.org/v1\n";
const AGE_SCRYPT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";
const MAX_AGE_HEADER_BYTES: usize = 64 * 1024;
const STREAM_CHUNK_PLAINTEXT_SIZE: usize = 64 * 1024;
const STREAM_TAG_SIZE: usize = 16;
const STREAM_CHUNK_CIPHERTEXT_SIZE: usize = STREAM_CHUNK_PLAINTEXT_SIZE + STREAM_TAG_SIZE;

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

struct ParsedAgeHeader {
    scrypt_salt: [u8; 16],
    log_n: u8,
    wrapped_file_key: Vec<u8>,
    header_mac: [u8; 32],
    header_body_for_mac: Vec<u8>,
    payload_offset: u64,
}

fn read_age_header(file: &mut File, file_size: u64) -> Result<ParsedAgeHeader, Error> {
    file.seek(SeekFrom::Start(0)).map_err(|_| Error::Input)?;
    let read_len = (file_size as usize).min(MAX_AGE_HEADER_BYTES);
    let mut buf = vec![0u8; read_len];
    file.read_exact(&mut buf).map_err(|_| Error::Input)?;

    if !buf.starts_with(AGE_HEADER_PREFIX) {
        return Err(Error::Input);
    }

    // Locate `--- <mac>\n` line cleanly.
    let mut pos = AGE_HEADER_PREFIX.len();
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut mac_line_start: Option<usize> = None;
    let mut payload_offset: Option<usize> = None;

    while pos < buf.len() {
        let line_start = pos;
        let Some(nl_rel) = buf[pos..].iter().position(|&b| b == b'\n') else {
            return Err(Error::Input);
        };
        let line = &buf[line_start..line_start + nl_rel];
        pos = line_start + nl_rel + 1;

        if line.starts_with(b"--- ") {
            mac_line_start = Some(line_start);
            payload_offset = Some(pos);
            lines.push(line);
            break;
        }
        lines.push(line);
        if lines.len() > 256 {
            return Err(Error::Limit);
        }
    }

    let (mac_start, payload_off) = match (mac_line_start, payload_offset) {
        (Some(ms), Some(po)) => (ms, po),
        _ => return Err(Error::Input),
    };

    // Header body for MAC ends right after `---` (3 bytes).
    let header_body_for_mac = buf[..mac_start + 3].to_vec();

    // Parse MAC line: `--- <b64_no_pad_32B>`
    let mac_line = lines.pop().ok_or(Error::Input)?;
    let mac_b64 = std::str::from_utf8(&mac_line[4..]).map_err(|_| Error::Input)?;
    let mac_bytes = B64_NO_PAD.decode(mac_b64).map_err(|_| Error::Input)?;
    let header_mac: [u8; 32] = mac_bytes.try_into().map_err(|_| Error::Input)?;

    // Parse stanza: must be a single `-> scrypt <salt> <logN>` stanza.
    if lines.len() < 2 {
        return Err(Error::Input);
    }
    let stanza_header = std::str::from_utf8(lines[0]).map_err(|_| Error::Input)?;
    let parts: Vec<&str> = stanza_header.split(' ').collect();
    if parts.len() != 4 || parts[0] != "->" {
        return Err(Error::Unsupported);
    }
    if parts[1] != "scrypt" {
        return Err(Error::Unsupported);
    }
    let salt_bytes = B64_NO_PAD.decode(parts[2]).map_err(|_| Error::Input)?;
    let scrypt_salt: [u8; 16] = salt_bytes.try_into().map_err(|_| Error::Input)?;

    if parts[3].is_empty()
        || (parts[3].len() > 1 && parts[3].starts_with('0'))
        || !parts[3].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Input);
    }
    let log_n: u8 = parts[3].parse().map_err(|_| Error::Limit)?;
    if log_n == 0 || log_n > AGE_MAX_SCRYPT_LOG_N {
        return Err(Error::Limit);
    }

    // Reject additional stanzas (Age spec mandates scrypt is the sole stanza).
    let mut body_b64 = String::new();
    for &bline in &lines[1..] {
        if bline.starts_with(b"-> ") {
            return Err(Error::Input);
        }
        let s = std::str::from_utf8(bline).map_err(|_| Error::Input)?;
        if s.len() > 64 {
            return Err(Error::Input);
        }
        body_b64.push_str(s);
    }
    let wrapped_file_key = B64_NO_PAD.decode(&body_b64).map_err(|_| Error::Input)?;
    if wrapped_file_key.len() != 32 {
        return Err(Error::Input);
    }

    Ok(ParsedAgeHeader {
        scrypt_salt,
        log_n,
        wrapped_file_key,
        header_mac,
        header_body_for_mac,
        payload_offset: payload_off as u64,
    })
}

fn stream_chunk_nonce(counter: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(is_final);
    nonce
}

pub fn process(
    file: &mut File,
    file_size: u64,
    source_path: &str,
    password: Option<&str>,
    session: &mut OutputSession,
    cancel: &AtomicBool,
) -> Result<Option<ContainerReport>, Error> {
    check_cancel(cancel)?;
    let header = read_age_header(file, file_size)?;
    let n: usize = 1usize << header.log_n;
    let kdf_summary = format!("scrypt (N={n}, r=8, p=1, logN={})", header.log_n);
    let derived_name = strip_extension_leaf(source_path, ".age");

    let mut extra = Map::new();
    extra.insert("scrypt_log_n".into(), json!(header.log_n));

    let Some(pw) = password else {
        return Ok(Some(ContainerReport {
            container_format: "age",
            decryption_status: "locked",
            kdf_summary,
            member_names: vec![derived_name],
            extracted_count: 0,
            creator_tool: Some("age".into()),
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    };

    // Derive wrapping key: scrypt(password, "age-encryption.org/v1/scrypt" || salt, 1 << logN, 8, 1)
    let mut labeled_salt = Vec::with_capacity(AGE_SCRYPT_LABEL.len() + 16);
    labeled_salt.extend_from_slice(AGE_SCRYPT_LABEL);
    labeled_salt.extend_from_slice(&header.scrypt_salt);

    let wrap_key_vec = scrypt_derive(pw.as_bytes(), &labeled_salt, n, 8, 1, 32, cancel).map_err(
        |e| match e {
            CryptoError::Cancelled => Error::Cancelled,
            CryptoError::InvalidParams => Error::Limit,
            CryptoError::AuthenticationFailed => Error::Input,
        },
    )?;
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    wrap_key.copy_from_slice(&wrap_key_vec);

    let zero_nonce = [0u8; 12];
    let file_key_vec = match chacha20_poly1305_open(
        &wrap_key,
        &zero_nonce,
        b"",
        &header.wrapped_file_key,
    ) {
        Ok(fk) if fk.len() == 16 => fk,
        _ => {
            session.abort();
            return Ok(Some(ContainerReport {
                container_format: "age",
                decryption_status: "wrong_password",
                kdf_summary,
                member_names: vec![derived_name],
                extracted_count: 0,
                creator_tool: Some("age".into()),
                hostname: None,
                username: None,
                created_at: None,
                extra_attributes: extra,
                derived_files: Vec::new(),
            }));
        }
    };

    // Verify header MAC in constant time.
    let header_hmac_key = hkdf_sha256_32(&file_key_vec, b"", b"header");
    let expected_mac = hmac_sha256(&*header_hmac_key, &header.header_body_for_mac);
    if !ct_eq(&expected_mac, &header.header_mac) {
        session.abort();
        return Ok(Some(ContainerReport {
            container_format: "age",
            decryption_status: "wrong_password",
            kdf_summary,
            member_names: vec![derived_name],
            extracted_count: 0,
            creator_tool: Some("age".into()),
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    }

    // Decrypt STREAM payload.
    let payload_total = file_size
        .checked_sub(header.payload_offset)
        .ok_or(Error::Input)?;
    // Must contain at least 16B stream nonce + 16B final chunk tag.
    if payload_total < 32 {
        return Err(Error::Input);
    }

    file.seek(SeekFrom::Start(header.payload_offset))
        .map_err(|_| Error::Input)?;
    let mut stream_nonce = [0u8; 16];
    file.read_exact(&mut stream_nonce)
        .map_err(|_| Error::Input)?;

    let payload_key = hkdf_sha256_32(&file_key_vec, &stream_nonce, b"payload");
    let mut remaining = payload_total - 16;

    let mut pending = if session.is_enabled() {
        Some(session.begin_file(&derived_name, "decrypted_copy")?)
    } else {
        None
    };

    let mut ct_buf = vec![0u8; STREAM_CHUNK_CIPHERTEXT_SIZE];
    let mut counter = 0u64;
    let mut total_plaintext = 0u64;

    while remaining > 0 {
        check_cancel(cancel)?;
        let is_final = remaining <= STREAM_CHUNK_CIPHERTEXT_SIZE as u64;
        let chunk_len = if is_final {
            remaining as usize
        } else {
            STREAM_CHUNK_CIPHERTEXT_SIZE
        };
        if chunk_len < STREAM_TAG_SIZE {
            return Err(Error::Input);
        }
        // Per Age STREAM spec, non-initial final chunks cannot be empty (prevents truncation).
        if is_final && counter > 0 && chunk_len == STREAM_TAG_SIZE {
            return Err(Error::Input);
        }

        file.read_exact(&mut ct_buf[..chunk_len])
            .map_err(|_| Error::Input)?;
        let chunk_nonce = stream_chunk_nonce(counter, is_final);
        let pt = chacha20_poly1305_open(&payload_key, &chunk_nonce, b"", &ct_buf[..chunk_len])
            .map_err(|_| Error::Authentication)?;

        total_plaintext = total_plaintext
            .checked_add(pt.len() as u64)
            .ok_or(Error::Limit)?;
        if total_plaintext > session.max_derived_bytes() {
            return Err(Error::Limit);
        }

        if let Some(ref mut p) = pending {
            p.write_chunk(&pt)?;
        }

        remaining -= chunk_len as u64;
        counter = counter.checked_add(1).ok_or(Error::Limit)?;
    }

    let mut derived_files = Vec::new();
    if let Some(p) = pending {
        let record = p.commit()?;
        session.register_committed(&record)?;
        derived_files.push(record);
    }

    extra.insert("plaintext_bytes".into(), json!(total_plaintext));
    extra.insert("stream_chunks".into(), json!(counter));

    Ok(Some(ContainerReport {
        container_format: "age",
        decryption_status: "decrypted",
        kdf_summary,
        member_names: vec![derived_name],
        extracted_count: derived_files.len(),
        creator_tool: Some("age".into()),
        hostname: None,
        username: None,
        created_at: None,
        extra_attributes: extra,
        derived_files,
    }))
}
