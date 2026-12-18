//! AESCrypt v2 (`AES\x02`, `*.aes`, used by Duplicati and standalone AESCrypt)
//! authenticated offline decryption.
//!
//! Format layout:
//! - Magic `AES\x02\x00` (5 bytes)
//! - Extensions: repeated `[u16 BE len][data]` terminated by `len == 0`
//! - 16-byte `init_iv`
//! - 48-byte `enc_iv_and_key` (AES-256-CBC encrypted 16B payload IV + 32B payload key)
//! - 32-byte `header_hmac` (`HMAC-SHA256(wrapping_key, enc_iv_and_key)`)
//! - Payload ciphertext (multiple of 16 bytes)
//! - 1-byte `last_block_mod16` (`0..=15`)
//! - 32-byte `payload_hmac` (`HMAC-SHA256(payload_key, payload_ciphertext)`)

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, generic_array::GenericArray};
use cbc::Decryptor;
use hmac::{Hmac, Mac};
use serde_json::{Map, json};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{CryptoError, aescrypt_v2_kdf, ct_eq, hmac_sha256};
use crate::output::{ContainerReport, OutputSession, strip_extension_leaf};

pub const AESCRYPT_V2_MAGIC: &[u8; 4] = b"AES\x02";

const MAX_EXTENSIONS: usize = 128;
const MAX_EXTENSION_TOTAL_BYTES: usize = 64 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

type Aes256CbcDec = Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

struct ParsedAesCryptHeader {
    creator_tool: Option<String>,
    init_iv: [u8; 16],
    enc_iv_and_key: [u8; 48],
    header_hmac: [u8; 32],
    payload_offset: u64,
    payload_len: u64,
    last_block_mod16: u8,
    payload_hmac: [u8; 32],
}

fn parse_aescrypt_header(file: &mut File, file_size: u64) -> Result<ParsedAesCryptHeader, Error> {
    file.seek(SeekFrom::Start(0)).map_err(|_| Error::Input)?;
    let mut magic = [0u8; 5];
    file.read_exact(&mut magic).map_err(|_| Error::Input)?;
    if &magic[..4] != AESCRYPT_V2_MAGIC {
        return Err(Error::Input);
    }

    let mut creator_tool: Option<String> = None;
    let mut ext_count = 0usize;
    let mut ext_total = 0usize;

    loop {
        let mut len_buf = [0u8; 2];
        file.read_exact(&mut len_buf).map_err(|_| Error::Input)?;
        let ext_len = u16::from_be_bytes(len_buf) as usize;
        if ext_len == 0 {
            break;
        }
        ext_count += 1;
        ext_total = ext_total.checked_add(ext_len).ok_or(Error::Limit)?;
        if ext_count > MAX_EXTENSIONS || ext_total > MAX_EXTENSION_TOTAL_BYTES {
            return Err(Error::Limit);
        }
        let mut ext_data = vec![0u8; ext_len];
        file.read_exact(&mut ext_data).map_err(|_| Error::Input)?;
        if let Some(nul) = ext_data.iter().position(|&b| b == 0)
            && &ext_data[..nul] == b"CREATED_BY"
            && let Ok(val) = std::str::from_utf8(&ext_data[nul + 1..])
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                creator_tool = Some(trimmed.chars().take(128).collect());
            }
        }
    }

    let mut init_iv = [0u8; 16];
    let mut enc_iv_and_key = [0u8; 48];
    let mut header_hmac = [0u8; 32];
    file.read_exact(&mut init_iv).map_err(|_| Error::Input)?;
    file.read_exact(&mut enc_iv_and_key)
        .map_err(|_| Error::Input)?;
    file.read_exact(&mut header_hmac)
        .map_err(|_| Error::Input)?;

    let payload_offset = file.stream_position().map_err(|_| Error::Input)?;
    // Trailer is 1-byte mod16 + 32-byte payload HMAC = 33 bytes
    let trailer_offset = file_size.checked_sub(33).ok_or(Error::Input)?;
    if trailer_offset < payload_offset {
        return Err(Error::Input);
    }
    let payload_len = trailer_offset - payload_offset;
    if payload_len % 16 != 0 {
        return Err(Error::Input);
    }

    file.seek(SeekFrom::Start(trailer_offset))
        .map_err(|_| Error::Input)?;
    let mut trailer = [0u8; 33];
    file.read_exact(&mut trailer).map_err(|_| Error::Input)?;
    let last_block_mod16 = trailer[0];
    if last_block_mod16 >= 16 || (payload_len == 0 && last_block_mod16 != 0) {
        return Err(Error::Input);
    }
    let mut payload_hmac = [0u8; 32];
    payload_hmac.copy_from_slice(&trailer[1..33]);

    Ok(ParsedAesCryptHeader {
        creator_tool,
        init_iv,
        enc_iv_and_key,
        header_hmac,
        payload_offset,
        payload_len,
        last_block_mod16,
        payload_hmac,
    })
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
    let header = parse_aescrypt_header(file, file_size)?;
    let kdf_summary = "SHA-256 iterated (8192 rounds, UTF-16LE)".to_string();
    let derived_name = strip_extension_leaf(source_path, ".aes");
    let creator_tool = header
        .creator_tool
        .clone()
        .or_else(|| Some("AESCrypt v2".into()));

    let plaintext_len = if header.payload_len == 0 {
        0u64
    } else if header.last_block_mod16 == 0 {
        header.payload_len
    } else {
        header.payload_len - (16 - u64::from(header.last_block_mod16))
    };

    let mut extra = Map::new();
    extra.insert("format_version".into(), json!(2));

    let Some(pw) = password else {
        return Ok(Some(ContainerReport {
            container_format: "aescrypt_v2",
            decryption_status: "locked",
            kdf_summary,
            member_names: vec![derived_name],
            extracted_count: 0,
            creator_tool,
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    };

    let wrapping_key = aescrypt_v2_kdf(pw, &header.init_iv, cancel).map_err(|e| match e {
        CryptoError::Cancelled => Error::Cancelled,
        CryptoError::InvalidParams => Error::Limit,
        CryptoError::AuthenticationFailed => Error::Input,
    })?;

    // Verify header HMAC-SHA256 in constant time.
    let expected_header_hmac = hmac_sha256(&*wrapping_key, &header.enc_iv_and_key);
    if !ct_eq(&expected_header_hmac, &header.header_hmac) {
        session.abort();
        return Ok(Some(ContainerReport {
            container_format: "aescrypt_v2",
            decryption_status: "wrong_password",
            kdf_summary,
            member_names: vec![derived_name],
            extracted_count: 0,
            creator_tool,
            hostname: None,
            username: None,
            created_at: None,
            extra_attributes: extra,
            derived_files: Vec::new(),
        }));
    }

    // Decrypt inner 16-byte IV + 32-byte payload AES-256 key.
    let mut inner = Zeroizing::new(header.enc_iv_and_key);
    let mut hdr_dec = Aes256CbcDec::new_from_slices(&*wrapping_key, &header.init_iv)
        .map_err(|_| Error::Input)?;
    for block in inner.chunks_exact_mut(16) {
        hdr_dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    let mut payload_iv = Zeroizing::new([0u8; 16]);
    let mut payload_key = Zeroizing::new([0u8; 32]);
    payload_iv.copy_from_slice(&inner[..16]);
    payload_key.copy_from_slice(&inner[16..48]);

    // Pass 1: Verify payload HMAC-SHA256 over full payload ciphertext before writing plaintext.
    file.seek(SeekFrom::Start(header.payload_offset))
        .map_err(|_| Error::Input)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&*payload_key)
        .expect("HMAC accepts any key size");
    let mut buf = Zeroizing::new(vec![0u8; STREAM_CHUNK_BYTES]);
    let mut remaining = header.payload_len;
    while remaining > 0 {
        check_cancel(cancel)?;
        let to_read = (remaining as usize).min(STREAM_CHUNK_BYTES);
        file.read_exact(&mut buf[..to_read])
            .map_err(|_| Error::Input)?;
        mac.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    let computed_payload_hmac = mac.finalize().into_bytes();
    if !ct_eq(&computed_payload_hmac, &header.payload_hmac) {
        session.abort();
        return Err(Error::Authentication);
    }

    if plaintext_len > session.max_derived_bytes() {
        return Err(Error::Limit);
    }

    // Pass 2: Decrypt authenticated payload ciphertext and materialize derived copy if requested.
    let mut derived_files = Vec::new();
    if session.is_enabled() {
        let mut pending = session.begin_file(&derived_name, "decrypted_copy")?;
        file.seek(SeekFrom::Start(header.payload_offset))
            .map_err(|_| Error::Input)?;
        let mut dec = Aes256CbcDec::new_from_slices(&*payload_key, &*payload_iv)
            .map_err(|_| Error::Input)?;
        let mut remaining_ct = header.payload_len;
        let mut remaining_pt = plaintext_len;
        while remaining_ct > 0 {
            check_cancel(cancel)?;
            let to_read = (remaining_ct as usize).min(STREAM_CHUNK_BYTES);
            file.read_exact(&mut buf[..to_read])
                .map_err(|_| Error::Input)?;
            for block in buf[..to_read].chunks_exact_mut(16) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
            }
            let valid_pt = (remaining_pt as usize).min(to_read);
            pending.write_chunk(&buf[..valid_pt])?;
            remaining_ct -= to_read as u64;
            remaining_pt -= valid_pt as u64;
        }
        let record = pending.commit()?;
        session.register_committed(&record)?;
        derived_files.push(record);
    }

    extra.insert("plaintext_bytes".into(), json!(plaintext_len));

    Ok(Some(ContainerReport {
        container_format: "aescrypt_v2",
        decryption_status: "decrypted",
        kdf_summary,
        member_names: vec![derived_name],
        extracted_count: derived_files.len(),
        creator_tool,
        hostname: None,
        username: None,
        created_at: None,
        extra_attributes: extra,
        derived_files,
    }))
}
