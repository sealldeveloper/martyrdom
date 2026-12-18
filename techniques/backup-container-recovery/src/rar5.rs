//! RAR5 (`Rar!\x1a\x07\x01\x00`) encrypted container parser and authenticated offline decryptor.
//!
//! Supports:
//! - `HEAD_CRYPT` (type 4) encrypted archive headers with `kdf_count <= 24` and `pswcheck`
//! - `HEAD_FILE` (type 2) with `FHEXTRA_CRYPT` (0x01), `FHEXTRA_HASH` (0x02, BLAKE2sp),
//!   and `FHEXTRA_REDIR` (0x05, symlink rejection)
//! - RAR5 PBKDF2-HMAC-SHA256 (`1 << kdf_count` key, `+16` hash key, `+16` pswcheck)
//! - AES-256-CBC decryption of encrypted headers and stored (`method == 0`) encrypted members
//! - CRC32 (plain & HASHMAC) and BLAKE2sp (plain & HASHMAC) integrity verification
//! - Graceful metadata reporting for RAR5 LZ compressed (`method != 0`) members without
//!   writing corrupt partial files.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, generic_array::GenericArray};
use cbc::Decryptor;
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{
    Blake2spHasher, CryptoError, RAR5_MAX_KDF_COUNT, Rar5Keys, ct_eq, rar5_crc32_mac,
    rar5_hash_mac, rar5_kdf,
};
use crate::output::{
    ContainerReport, DerivedFileRecord, MAX_MEMBER_NAMES_REPORTED, OutputSession,
    validate_member_path,
};

pub const RAR5_MAGIC: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

const HEAD_MAIN: u64 = 1;
const HEAD_FILE: u64 = 2;
const HEAD_SERVICE: u64 = 3;
const HEAD_CRYPT: u64 = 4;
const HEAD_ENDARC: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;

const CHFL_CRYPT_PSWCHECK: u64 = 0x0001;

const FHFL_DIRECTORY: u64 = 0x0001;
const FHFL_UTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;
const FHFL_UNPUNKNOWN: u64 = 0x0008;

const FHEXTRA_CRYPT: u64 = 0x01;
const FHEXTRA_HASH: u64 = 0x02;
const FHEXTRA_REDIR: u64 = 0x05;

const FHEXTRA_CRYPT_PSWCHECK: u64 = 0x0001;
const FHEXTRA_CRYPT_HASHMAC: u64 = 0x0002;

const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
const MAX_BLOCKS: usize = 100_000;
const CHUNK_BYTES: usize = 64 * 1024;

type Aes256CbcDec = Decryptor<Aes256>;

fn check_cancel(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

fn map_crypto(err: CryptoError) -> Error {
    match err {
        CryptoError::Cancelled => Error::Cancelled,
        CryptoError::InvalidParams => Error::Limit,
        CryptoError::AuthenticationFailed => Error::Input,
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, Error> {
        if self.pos >= self.data.len() {
            return Err(Error::Input);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u32_le(&mut self) -> Result<u32, Error> {
        let s = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(len).ok_or(Error::Input)?;
        if end > self.data.len() {
            return Err(Error::Input);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_vint(&mut self) -> Result<u64, Error> {
        let mut value = 0u64;
        for shift in 0..10 {
            let b = self.read_u8()?;
            let part = u64::from(b & 0x7f);
            if shift == 9 && part > 1 {
                return Err(Error::Input);
            }
            value |= part << (shift * 7);
            if (b & 0x80) == 0 {
                return Ok(value);
            }
        }
        Err(Error::Input)
    }
}

fn read_vint_from_slice(data: &[u8]) -> Result<(u64, usize), Error> {
    let mut r = SliceReader::new(data);
    let val = r.read_vint()?;
    Ok((val, r.pos))
}

fn read_vint_from_file(file: &mut File, buf_out: &mut Vec<u8>) -> Result<u64, Error> {
    let mut value = 0u64;
    let mut byte = [0u8; 1];
    for shift in 0..10 {
        file.read_exact(&mut byte).map_err(|_| Error::Input)?;
        let b = byte[0];
        buf_out.push(b);
        let part = u64::from(b & 0x7f);
        if shift == 9 && part > 1 {
            return Err(Error::Input);
        }
        value |= part << (shift * 7);
        if (b & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err(Error::Input)
}

#[derive(Clone)]
struct CryptInfo {
    kdf_count: u8,
    salt: [u8; 16],
    iv: Option<[u8; 16]>,
    pswcheck: Option<([u8; 8], [u8; 4])>,
    use_hashmac: bool,
}

struct ParsedHeader {
    header_type: u64,
    data_size: u64,
    data_offset: u64,
    body: Vec<u8>,
    extra_size: usize,
    body_payload_start: usize,
}

struct FileCryptExtra {
    crypt: CryptInfo,
    blake2sp: Option<[u8; 32]>,
    has_redir: bool,
}

fn verify_pswcheck_pair(derived: &[u8; 8], stored_check: &[u8; 8], stored_csum: &[u8; 4]) -> bool {
    let csum = Sha256::digest(stored_check);
    if !ct_eq(&csum[..4], stored_csum) {
        return false;
    }
    ct_eq(derived, stored_check)
}

fn parse_crypt_header(body: &[u8]) -> Result<CryptInfo, Error> {
    let mut r = SliceReader::new(body);
    let enc_version = r.read_vint()?;
    if enc_version != 0 {
        return Err(Error::Unsupported);
    }
    let enc_flags = r.read_vint()?;
    let kdf_count = r.read_u8()?;
    if kdf_count > RAR5_MAX_KDF_COUNT {
        return Err(Error::Limit);
    }
    let salt: [u8; 16] = r.read_bytes(16)?.try_into().map_err(|_| Error::Input)?;
    let pswcheck = if (enc_flags & CHFL_CRYPT_PSWCHECK) != 0 {
        let check: [u8; 8] = r.read_bytes(8)?.try_into().map_err(|_| Error::Input)?;
        let csum: [u8; 4] = r.read_bytes(4)?.try_into().map_err(|_| Error::Input)?;
        Some((check, csum))
    } else {
        None
    };
    Ok(CryptInfo {
        kdf_count,
        salt,
        iv: None,
        pswcheck,
        use_hashmac: false,
    })
}

fn read_plain_block(file: &mut File, file_size: u64) -> Result<Option<ParsedHeader>, Error> {
    let pos = file.stream_position().map_err(|_| Error::Input)?;
    if pos >= file_size {
        return Ok(None);
    }
    if file_size - pos < 5 {
        return Err(Error::Input);
    }
    let mut crc_bytes = [0u8; 4];
    file.read_exact(&mut crc_bytes).map_err(|_| Error::Input)?;
    let expected_crc = u32::from_le_bytes(crc_bytes);

    let mut vint_bytes = Vec::with_capacity(10);
    let header_size_u64 = read_vint_from_file(file, &mut vint_bytes)?;
    if header_size_u64 == 0 || header_size_u64 > MAX_HEADER_BYTES as u64 {
        return Err(Error::Limit);
    }
    let header_size = header_size_u64 as usize;
    let mut body = vec![0u8; header_size];
    file.read_exact(&mut body).map_err(|_| Error::Input)?;

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&vint_bytes);
    hasher.update(&body);
    if hasher.finalize() != expected_crc {
        return Err(Error::Input);
    }

    parse_header_common(body, file.stream_position().map_err(|_| Error::Input)?)
        .map(Some)
}

enum EncryptedBlockResult {
    Eof,
    WrongPassword,
    Header(ParsedHeader),
}

fn read_encrypted_block(
    file: &mut File,
    file_size: u64,
    header_key: &[u8; 32],
) -> Result<EncryptedBlockResult, Error> {
    let pos = file.stream_position().map_err(|_| Error::Input)?;
    if pos >= file_size {
        return Ok(EncryptedBlockResult::Eof);
    }
    if file_size - pos < 32 {
        return Err(Error::Input);
    }
    let mut iv = [0u8; 16];
    file.read_exact(&mut iv).map_err(|_| Error::Input)?;

    let mut first_block = [0u8; 16];
    file.read_exact(&mut first_block)
        .map_err(|_| Error::Input)?;

    let mut dec = Aes256CbcDec::new_from_slices(header_key, &iv).map_err(|_| Error::Input)?;
    dec.decrypt_block_mut(GenericArray::from_mut_slice(&mut first_block));

    let expected_crc = u32::from_le_bytes([
        first_block[0],
        first_block[1],
        first_block[2],
        first_block[3],
    ]);
    let Ok((header_size_u64, vint_len)) = read_vint_from_slice(&first_block[4..]) else {
        return Ok(EncryptedBlockResult::WrongPassword);
    };
    if header_size_u64 == 0 || header_size_u64 > MAX_HEADER_BYTES as u64 {
        return Ok(EncryptedBlockResult::WrongPassword);
    }
    let header_size = header_size_u64 as usize;
    let total_unpadded = 4usize
        .checked_add(vint_len)
        .and_then(|v| v.checked_add(header_size))
        .ok_or(Error::Limit)?;
    let total_padded = (total_unpadded + 15) & !15;
    if total_padded > MAX_HEADER_BYTES + 32 {
        return Ok(EncryptedBlockResult::WrongPassword);
    }

    let remaining_padded = total_padded.saturating_sub(16);
    if (file_size - pos) < (16 + total_padded) as u64 {
        return Ok(EncryptedBlockResult::WrongPassword);
    }

    let mut full = Zeroizing::new(vec![0u8; total_padded]);
    full[..16].copy_from_slice(&first_block);
    if remaining_padded > 0 {
        file.read_exact(&mut full[16..]).map_err(|_| Error::Input)?;
        for chunk in full[16..].chunks_exact_mut(16) {
            dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
        }
    }

    let actual_crc = crc32fast::hash(&full[4..total_unpadded]);
    if actual_crc != expected_crc {
        return Ok(EncryptedBlockResult::WrongPassword);
    }

    let body = full[4 + vint_len..total_unpadded].to_vec();
    let data_offset = file.stream_position().map_err(|_| Error::Input)?;
    Ok(EncryptedBlockResult::Header(parse_header_common(
        body,
        data_offset,
    )?))
}

fn parse_header_common(body: Vec<u8>, data_offset: u64) -> Result<ParsedHeader, Error> {
    let mut r = SliceReader::new(&body);
    let header_type = r.read_vint()?;
    let header_flags = r.read_vint()?;
    let extra_size = if (header_flags & HFL_EXTRA) != 0 {
        let sz = r.read_vint()?;
        if sz > body.len() as u64 {
            return Err(Error::Input);
        }
        sz as usize
    } else {
        0
    };
    let data_size = if (header_flags & HFL_DATA) != 0 {
        r.read_vint()?
    } else {
        0
    };
    let body_payload_start = r.pos;
    if body_payload_start + extra_size > body.len() {
        return Err(Error::Input);
    }
    Ok(ParsedHeader {
        header_type,
        data_size,
        data_offset,
        body,
        extra_size,
        body_payload_start,
    })
}

fn parse_file_extra(extra: &[u8]) -> Result<Option<FileCryptExtra>, Error> {
    let mut r = SliceReader::new(extra);
    let mut crypt: Option<CryptInfo> = None;
    let mut blake2sp: Option<[u8; 32]> = None;
    let mut has_redir = false;

    while r.remaining() > 0 {
        let rec_size = r.read_vint()? as usize;
        let rec_bytes = r.read_bytes(rec_size)?;
        let mut rr = SliceReader::new(rec_bytes);
        let rec_type = rr.read_vint()?;
        match rec_type {
            FHEXTRA_CRYPT => {
                let enc_version = rr.read_vint()?;
                if enc_version != 0 {
                    return Err(Error::Unsupported);
                }
                let enc_flags = rr.read_vint()?;
                let kdf_count = rr.read_u8()?;
                if kdf_count > RAR5_MAX_KDF_COUNT {
                    return Err(Error::Limit);
                }
                let salt: [u8; 16] = rr.read_bytes(16)?.try_into().map_err(|_| Error::Input)?;
                let iv: [u8; 16] = rr.read_bytes(16)?.try_into().map_err(|_| Error::Input)?;
                let pswcheck = if (enc_flags & FHEXTRA_CRYPT_PSWCHECK) != 0 {
                    let check: [u8; 8] = rr.read_bytes(8)?.try_into().map_err(|_| Error::Input)?;
                    let csum: [u8; 4] = rr.read_bytes(4)?.try_into().map_err(|_| Error::Input)?;
                    Some((check, csum))
                } else {
                    None
                };
                crypt = Some(CryptInfo {
                    kdf_count,
                    salt,
                    iv: Some(iv),
                    pswcheck,
                    use_hashmac: (enc_flags & FHEXTRA_CRYPT_HASHMAC) != 0,
                });
            }
            FHEXTRA_HASH => {
                let hash_type = rr.read_vint()?;
                if hash_type == 0x00 && rr.remaining() >= 32 {
                    let digest: [u8; 32] =
                        rr.read_bytes(32)?.try_into().map_err(|_| Error::Input)?;
                    blake2sp = Some(digest);
                }
            }
            FHEXTRA_REDIR => {
                has_redir = true;
            }
            _ => {}
        }
    }

    Ok(crypt.map(|c| FileCryptExtra {
        crypt: c,
        blake2sp,
        has_redir,
    }))
}

struct ParsedFileEntry {
    name: String,
    is_dir: bool,
    unpacked_size: u64,
    unpacked_unknown: bool,
    crc32: Option<u32>,
    compression_method: u8,
    data_offset: u64,
    data_size: u64,
    crypt_extra: Option<FileCryptExtra>,
}

fn parse_file_header(hdr: &ParsedHeader) -> Result<ParsedFileEntry, Error> {
    let payload_end = hdr.body.len() - hdr.extra_size;
    let payload = &hdr.body[hdr.body_payload_start..payload_end];
    let extra = &hdr.body[payload_end..];

    let mut r = SliceReader::new(payload);
    let file_flags = r.read_vint()?;
    let unpacked_size = r.read_vint()?;
    let _attributes = r.read_vint()?;
    if (file_flags & FHFL_UTIME) != 0 {
        let _mtime = r.read_u32_le()?;
    }
    let crc32 = if (file_flags & FHFL_CRC32) != 0 {
        Some(r.read_u32_le()?)
    } else {
        None
    };
    let comp_info = r.read_vint()?;
    let compression_method = ((comp_info >> 7) & 0x07) as u8;
    let _host_os = r.read_vint()?;
    let name_len = r.read_vint()? as usize;
    if name_len == 0 || name_len > 4096 {
        return Err(Error::Input);
    }
    let name_bytes = r.read_bytes(name_len)?;
    let raw_name = std::str::from_utf8(name_bytes).map_err(|_| Error::Input)?;
    let name = validate_member_path(raw_name)?;

    let crypt_extra = parse_file_extra(extra)?;

    Ok(ParsedFileEntry {
        name,
        is_dir: (file_flags & FHFL_DIRECTORY) != 0,
        unpacked_size,
        unpacked_unknown: (file_flags & FHFL_UNPUNKNOWN) != 0,
        crc32,
        compression_method,
        data_offset: hdr.data_offset,
        data_size: hdr.data_size,
        crypt_extra,
    })
}

fn format_kdf_summary(kdf_count: u8) -> String {
    let iters = 1u64 << kdf_count;
    format!("PBKDF2-HMAC-SHA256 (2^{kdf_count} = {iters} iterations)")
}

pub fn process(
    file: &mut File,
    file_size: u64,
    password: Option<&str>,
    session: &mut OutputSession,
    cancel: &AtomicBool,
) -> Result<Option<ContainerReport>, Error> {
    check_cancel(cancel)?;
    file.seek(SeekFrom::Start(0)).map_err(|_| Error::Input)?;
    let mut magic = [0u8; 8];
    if file.read_exact(&mut magic).is_err() || &magic != RAR5_MAGIC {
        return Ok(None);
    }

    let mut header_crypt: Option<CryptInfo> = None;
    let mut header_key: Option<Zeroizing<[u8; 32]>> = None;
    let mut key_cache: HashMap<(u8, [u8; 16]), Rar5Keys> = HashMap::new();

    let mut first_kdf_count: Option<u8> = None;
    let mut header_encrypted = false;
    let mut any_file_encrypted = false;
    let mut member_names: Vec<String> = Vec::new();
    let mut derived_files: Vec<DerivedFileRecord> = Vec::new();
    let mut compressed_encrypted_count = 0usize;
    let mut verified_unlock = false;

    for _ in 0..MAX_BLOCKS {
        check_cancel(cancel)?;
        let hdr = if let Some(ref hkey) = header_key {
            match read_encrypted_block(file, file_size, hkey)? {
                EncryptedBlockResult::Eof => break,
                EncryptedBlockResult::WrongPassword => {
                    session.abort();
                    let mut extra = Map::new();
                    extra.insert("header_encrypted".into(), json!(true));
                    return Ok(Some(ContainerReport {
                        container_format: "rar5",
                        decryption_status: "wrong_password",
                        kdf_summary: format_kdf_summary(first_kdf_count.unwrap_or(15)),
                        member_names: Vec::new(),
                        extracted_count: 0,
                        creator_tool: Some("RAR5".into()),
                        hostname: None,
                        username: None,
                        created_at: None,
                        extra_attributes: extra,
                        derived_files: Vec::new(),
                    }));
                }
                EncryptedBlockResult::Header(h) => h,
            }
        } else {
            match read_plain_block(file, file_size)? {
                Some(h) => h,
                None => break,
            }
        };

        let next_block_offset = hdr
            .data_offset
            .checked_add(hdr.data_size)
            .ok_or(Error::Input)?;
        if next_block_offset > file_size {
            return Err(Error::Input);
        }

        match hdr.header_type {
            HEAD_CRYPT => {
                if header_encrypted {
                    return Err(Error::Input);
                }
                let payload = &hdr.body[hdr.body_payload_start..hdr.body.len() - hdr.extra_size];
                let info = parse_crypt_header(payload)?;
                header_encrypted = true;
                first_kdf_count = Some(info.kdf_count);
                let Some(pw) = password else {
                    let mut extra = Map::new();
                    extra.insert("header_encrypted".into(), json!(true));
                    return Ok(Some(ContainerReport {
                        container_format: "rar5",
                        decryption_status: "locked",
                        kdf_summary: format_kdf_summary(info.kdf_count),
                        member_names: Vec::new(),
                        extracted_count: 0,
                        creator_tool: Some("RAR5".into()),
                        hostname: None,
                        username: None,
                        created_at: None,
                        extra_attributes: extra,
                        derived_files: Vec::new(),
                    }));
                };

                let keys = rar5_kdf(pw.as_bytes(), &info.salt, info.kdf_count, cancel)
                    .map_err(map_crypto)?;
                if let Some((stored_check, stored_csum)) = info.pswcheck
                    && !verify_pswcheck_pair(&keys.pswcheck, &stored_check, &stored_csum)
                {
                    session.abort();
                    let mut extra = Map::new();
                    extra.insert("header_encrypted".into(), json!(true));
                    return Ok(Some(ContainerReport {
                        container_format: "rar5",
                        decryption_status: "wrong_password",
                        kdf_summary: format_kdf_summary(info.kdf_count),
                        member_names: Vec::new(),
                        extracted_count: 0,
                        creator_tool: Some("RAR5".into()),
                        hostname: None,
                        username: None,
                        created_at: None,
                        extra_attributes: extra,
                        derived_files: Vec::new(),
                    }));
                }
                header_key = Some(Zeroizing::new(*keys.aes_key));
                key_cache.insert((info.kdf_count, info.salt), keys);
                header_crypt = Some(info);
                verified_unlock = true;
            }
            HEAD_MAIN | HEAD_SERVICE => {
                if header_crypt.is_some() {
                    verified_unlock = true;
                }
            }
            HEAD_FILE => {
                let entry = parse_file_header(&hdr)?;
                if member_names.len() < MAX_MEMBER_NAMES_REPORTED {
                    member_names.push(entry.name.clone());
                }

                if let Some(ref fextra) = entry.crypt_extra {
                    any_file_encrypted = true;
                    if first_kdf_count.is_none() {
                        first_kdf_count = Some(fextra.crypt.kdf_count);
                    }

                    if fextra.has_redir {
                        return Err(Error::Unsupported);
                    }

                    if let Some(pw) = password {
                        let cache_key = (fextra.crypt.kdf_count, fextra.crypt.salt);
                        if !key_cache.contains_key(&cache_key) {
                            let derived = rar5_kdf(
                                pw.as_bytes(),
                                &fextra.crypt.salt,
                                fextra.crypt.kdf_count,
                                cancel,
                            )
                            .map_err(map_crypto)?;
                            key_cache.insert(cache_key, derived);
                        }
                        let keys = key_cache.get(&cache_key).expect("just inserted");

                        if let Some((stored_check, stored_csum)) = fextra.crypt.pswcheck {
                            if !verify_pswcheck_pair(&keys.pswcheck, &stored_check, &stored_csum) {
                                session.abort();
                                let mut extra = Map::new();
                                extra.insert("header_encrypted".into(), json!(header_encrypted));
                                return Ok(Some(ContainerReport {
                                    container_format: "rar5",
                                    decryption_status: "wrong_password",
                                    kdf_summary: format_kdf_summary(
                                        first_kdf_count.unwrap_or(fextra.crypt.kdf_count),
                                    ),
                                    member_names,
                                    extracted_count: 0,
                                    creator_tool: Some("RAR5".into()),
                                    hostname: None,
                                    username: None,
                                    created_at: None,
                                    extra_attributes: extra,
                                    derived_files: Vec::new(),
                                }));
                            }
                            verified_unlock = true;
                        }

                        if !entry.is_dir {
                            if entry.compression_method == 0 {
                                if entry.unpacked_unknown {
                                    return Err(Error::Unsupported);
                                }
                                let iv = fextra.crypt.iv.ok_or(Error::Input)?;
                                if entry.data_size % 16 != 0
                                    || entry.data_size < entry.unpacked_size
                                    || entry.data_size - entry.unpacked_size >= 16
                                {
                                    return Err(Error::Input);
                                }
                                if entry.unpacked_size > session.max_derived_bytes() {
                                    return Err(Error::Limit);
                                }
                                if entry.crc32.is_none() && fextra.blake2sp.is_none() {
                                    return Err(Error::Unsupported);
                                }

                                let ok = decrypt_and_verify_stored_member(
                                    file,
                                    &entry,
                                    keys,
                                    &iv,
                                    fextra.crypt.use_hashmac,
                                    fextra.blake2sp,
                                    session,
                                    &mut derived_files,
                                    cancel,
                                )?;
                                if !ok {
                                    session.abort();
                                    let mut extra = Map::new();
                                    extra.insert(
                                        "header_encrypted".into(),
                                        json!(header_encrypted),
                                    );
                                    return Ok(Some(ContainerReport {
                                        container_format: "rar5",
                                        decryption_status: "wrong_password",
                                        kdf_summary: format_kdf_summary(
                                            first_kdf_count.unwrap_or(fextra.crypt.kdf_count),
                                        ),
                                        member_names,
                                        extracted_count: 0,
                                        creator_tool: Some("RAR5".into()),
                                        hostname: None,
                                        username: None,
                                        created_at: None,
                                        extra_attributes: extra,
                                        derived_files: Vec::new(),
                                    }));
                                }
                                verified_unlock = true;
                            } else {
                                // RAR5 LZ compressed methods (1..=5): report verified metadata cleanly.
                                compressed_encrypted_count += 1;
                            }
                        }
                    }
                }
            }
            HEAD_ENDARC => break,
            _ => {}
        }

        file.seek(SeekFrom::Start(next_block_offset))
            .map_err(|_| Error::Input)?;
    }

    if !header_encrypted && !any_file_encrypted {
        return Ok(None);
    }

    let kdf_summary = format_kdf_summary(first_kdf_count.unwrap_or(15));
    let mut extra = Map::new();
    extra.insert("header_encrypted".into(), json!(header_encrypted));
    if compressed_encrypted_count > 0 {
        extra.insert(
            "compressed_members_not_extracted".into(),
            json!(compressed_encrypted_count),
        );
    }

    let status = if password.is_none() {
        "locked"
    } else if verified_unlock {
        "decrypted"
    } else {
        "wrong_password"
    };

    Ok(Some(ContainerReport {
        container_format: "rar5",
        decryption_status: status,
        kdf_summary,
        member_names,
        extracted_count: derived_files.len(),
        creator_tool: Some("RAR5".into()),
        hostname: None,
        username: None,
        created_at: None,
        extra_attributes: extra,
        derived_files,
    }))
}

#[allow(clippy::too_many_arguments)]
fn decrypt_and_verify_stored_member(
    file: &mut File,
    entry: &ParsedFileEntry,
    keys: &Rar5Keys,
    iv: &[u8; 16],
    use_hashmac: bool,
    expected_blake2sp: Option<[u8; 32]>,
    session: &mut OutputSession,
    derived_files: &mut Vec<DerivedFileRecord>,
    cancel: &AtomicBool,
) -> Result<bool, Error> {
    file.seek(SeekFrom::Start(entry.data_offset))
        .map_err(|_| Error::Input)?;

    let mut dec =
        Aes256CbcDec::new_from_slices(&*keys.aes_key, iv).map_err(|_| Error::Input)?;
    let mut crc_hasher = crc32fast::Hasher::new();
    let mut blake_hasher = expected_blake2sp.map(|_| Blake2spHasher::new());

    let mut pending = if session.is_enabled() {
        Some(session.begin_file(&entry.name, "decrypted_archive_member")?)
    } else {
        None
    };

    let mut buf = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
    let mut remaining_ct = entry.data_size;
    let mut remaining_pt = entry.unpacked_size;

    while remaining_ct > 0 {
        check_cancel(cancel)?;
        let to_read = (remaining_ct as usize).min(CHUNK_BYTES);
        // Ensure chunk is a multiple of 16 bytes (CHUNK_BYTES is 64 KiB, data_size % 16 == 0)
        file.read_exact(&mut buf[..to_read])
            .map_err(|_| Error::Input)?;
        for block in buf[..to_read].chunks_exact_mut(16) {
            dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
        }
        let valid_pt = (remaining_pt as usize).min(to_read);
        let pt_slice = &buf[..valid_pt];
        crc_hasher.update(pt_slice);
        if let Some(ref mut bh) = blake_hasher {
            bh.update(pt_slice);
        }
        if let Some(ref mut p) = pending {
            p.write_chunk(pt_slice)?;
        }
        remaining_ct -= to_read as u64;
        remaining_pt -= valid_pt as u64;
    }

    // Verify CRC32 (plain or HASHMAC)
    if let Some(expected_crc) = entry.crc32 {
        let actual_crc = crc_hasher.finalize();
        let computed = if use_hashmac {
            rar5_crc32_mac(&keys.hash_key, actual_crc)
        } else {
            actual_crc
        };
        if !ct_eq(&computed.to_le_bytes(), &expected_crc.to_le_bytes()) {
            return Ok(false);
        }
    }

    // Verify BLAKE2sp (plain or HASHMAC)
    if let (Some(expected_hash), Some(bh)) = (expected_blake2sp, blake_hasher) {
        let digest = bh.finalize();
        let computed = if use_hashmac {
            rar5_hash_mac(&keys.hash_key, &digest)
        } else {
            digest
        };
        if !ct_eq(&computed, &expected_hash) {
            return Ok(false);
        }
    }

    if let Some(p) = pending {
        let record = p.commit()?;
        session.register_committed(&record)?;
        derived_files.push(record);
    }
    Ok(true)
}
