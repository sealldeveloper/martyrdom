//! Pure-Rust KeePass 1.x (`.kdb`) header parser, AES-256-ECB key transformer,
//! AES-256-CBC and Twofish-256-CBC authenticated decryptor, and TLV record parser.

use aes::{
    Aes256,
    cipher::{BlockDecrypt as AesBlockDecrypt, BlockEncrypt as AesBlockEncrypt, KeyInit as AesKeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};
use subtle::ConstantTimeEq;
use twofish::{
    Twofish,
    cipher::{Block as TwofishBlock, BlockCipherDecrypt as TwofishBlockDecrypt, KeyInit as TwofishKeyInit},
};
use zeroize::{Zeroize, Zeroizing};

pub const KDB_SIGNATURE1: u32 = 0x9AA2_D903;
pub const KDB_SIGNATURE2: u32 = 0xB54B_FB65;
pub const KDB_HEADER_LEN: usize = 124;
pub const MAX_TRANSFORM_ROUNDS: u32 = 10_000_000;
pub const MAX_GROUPS: u32 = 100_000;
pub const MAX_ENTRIES: u32 = 500_000;

pub const FLAG_SHA2: u32 = 0x01;
pub const FLAG_AES: u32 = 0x02;
pub const FLAG_TWOFISH: u32 = 0x08;

const CANCEL_CHECK_INTERVAL_ROUNDS: u32 = 4096;
const CANCEL_CHECK_INTERVAL_BLOCKS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdbCipher {
    Aes256,
    Twofish256,
}

impl KdbCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256 => "aes-256-cbc",
            Self::Twofish256 => "twofish-256-cbc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbHeader {
    pub flags: u32,
    pub version: u32,
    pub cipher: KdbCipher,
    pub master_seed: [u8; 16],
    pub encryption_iv: [u8; 16],
    pub num_groups: u32,
    pub num_entries: u32,
    pub contents_hash: [u8; 32],
    pub transform_seed: [u8; 32],
    pub transform_rounds: u32,
}

impl KdbHeader {
    pub fn kdf_summary(&self) -> String {
        format!(
            "keepass_kdb1_aes256_ecb(rounds={}, cipher={}, groups={}, entries={})",
            self.transform_rounds,
            self.cipher.as_str(),
            self.num_groups,
            self.num_entries
        )
    }
}

#[derive(Debug, Clone)]
pub struct KdbEntry {
    pub title: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub group_or_folder: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdbError {
    Malformed,
    WorkFactorLimit,
    AuthenticationFailed,
    Cancelled,
}

pub fn has_kdb_magic(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let sig1 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let sig2 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    sig1 == KDB_SIGNATURE1 && sig2 == KDB_SIGNATURE2
}

pub fn parse_header(data: &[u8]) -> Result<(KdbHeader, &[u8]), KdbError> {
    if data.len() < KDB_HEADER_LEN + 16 {
        return Err(KdbError::Malformed);
    }
    if !has_kdb_magic(data) {
        return Err(KdbError::Malformed);
    }

    let flags = read_u32_le(data, 8)?;
    let version = read_u32_le(data, 12)?;

    let use_aes = (flags & FLAG_AES) != 0;
    let use_twofish = (flags & FLAG_TWOFISH) != 0;
    let cipher = match (use_aes, use_twofish) {
        (true, false) => KdbCipher::Aes256,
        (false, true) => KdbCipher::Twofish256,
        _ => return Err(KdbError::Malformed),
    };

    let num_groups = read_u32_le(data, 48)?;
    let num_entries = read_u32_le(data, 52)?;
    if num_groups > MAX_GROUPS || num_entries > MAX_ENTRIES {
        return Err(KdbError::Malformed);
    }

    let transform_rounds = read_u32_le(data, 120)?;
    if transform_rounds == 0 || transform_rounds > MAX_TRANSFORM_ROUNDS {
        return Err(KdbError::WorkFactorLimit);
    }

    let ciphertext = &data[KDB_HEADER_LEN..];
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(KdbError::Malformed);
    }

    let mut master_seed = [0u8; 16];
    master_seed.copy_from_slice(&data[16..32]);
    let mut encryption_iv = [0u8; 16];
    encryption_iv.copy_from_slice(&data[32..48]);
    let mut contents_hash = [0u8; 32];
    contents_hash.copy_from_slice(&data[56..88]);
    let mut transform_seed = [0u8; 32];
    transform_seed.copy_from_slice(&data[88..120]);

    Ok((
        KdbHeader {
            flags,
            version,
            cipher,
            master_seed,
            encryption_iv,
            num_groups,
            num_entries,
            contents_hash,
            transform_seed,
            transform_rounds,
        },
        ciphertext,
    ))
}

pub fn decrypt_and_parse(
    header: &KdbHeader,
    ciphertext: &[u8],
    password: Option<&str>,
    keyfile_bytes: Option<&[u8]>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<KdbEntry>, KdbError> {
    check_cancelled(cancelled)?;

    let final_key = derive_final_key(header, password, keyfile_bytes, cancelled)?;
    let decrypted_padded = match header.cipher {
        KdbCipher::Aes256 => {
            decrypt_aes256_cbc(&final_key, &header.encryption_iv, ciphertext, cancelled)?
        }
        KdbCipher::Twofish256 => {
            decrypt_twofish256_cbc(&final_key, &header.encryption_iv, ciphertext, cancelled)?
        }
    };
    drop(final_key);
    check_cancelled(cancelled)?;

    let plaintext = unpad_pkcs7_zeroizing(decrypted_padded)?;

    // Constant-time authentication against the header's SHA-256 contents_hash.
    let mut actual_hash = Sha256::digest(&*plaintext);
    let matches = bool::from(actual_hash.as_slice().ct_eq(&header.contents_hash));
    actual_hash.as_mut_slice().zeroize();
    if !matches {
        return Err(KdbError::AuthenticationFailed);
    }

    parse_tlv_payload(&plaintext, header.num_groups, header.num_entries, max_records, cancelled)
}

fn derive_final_key(
    header: &KdbHeader,
    password: Option<&str>,
    keyfile_bytes: Option<&[u8]>,
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<[u8; 32]>, KdbError> {
    let composite_key = build_composite_key(password, keyfile_bytes)?;

    let aes = Aes256::new_from_slice(&header.transform_seed).map_err(|_| KdbError::Malformed)?;
    let mut left = aes::Block::from_slice(&composite_key[0..16]).to_owned();
    let mut right = aes::Block::from_slice(&composite_key[16..32]).to_owned();
    drop(composite_key);

    for round in 0..header.transform_rounds {
        if round.is_multiple_of(CANCEL_CHECK_INTERVAL_ROUNDS) {
            check_cancelled(cancelled)?;
        }
        aes.encrypt_block(&mut left);
        aes.encrypt_block(&mut right);
    }
    check_cancelled(cancelled)?;

    let mut transformed_hasher = Sha256::new();
    transformed_hasher.update(left.as_slice());
    transformed_hasher.update(right.as_slice());
    left.as_mut_slice().zeroize();
    right.as_mut_slice().zeroize();
    let mut transformed_hash = Zeroizing::new([0u8; 32]);
    let mut raw_t = transformed_hasher.finalize();
    transformed_hash.copy_from_slice(&raw_t);
    raw_t.as_mut_slice().zeroize();

    let mut final_hasher = Sha256::new();
    final_hasher.update(header.master_seed);
    final_hasher.update(&*transformed_hash);
    drop(transformed_hash);
    let mut final_key = Zeroizing::new([0u8; 32]);
    let mut raw_f = final_hasher.finalize();
    final_key.copy_from_slice(&raw_f);
    raw_f.as_mut_slice().zeroize();

    Ok(final_key)
}

fn build_composite_key(
    password: Option<&str>,
    keyfile_bytes: Option<&[u8]>,
) -> Result<Zeroizing<[u8; 32]>, KdbError> {
    match (password, keyfile_bytes) {
        (Some(pw), None) => Ok(sha256_zeroizing(pw.as_bytes())),
        (None, Some(kf)) => Ok(derive_keyfile_hash(kf)),
        (Some(pw), Some(kf)) => {
            let pw_hash = sha256_zeroizing(pw.as_bytes());
            let kf_hash = derive_keyfile_hash(kf);
            let mut hasher = Sha256::new();
            hasher.update(&*pw_hash);
            hasher.update(&*kf_hash);
            let mut out = Zeroizing::new([0u8; 32]);
            let mut digest = hasher.finalize();
            out.copy_from_slice(&digest);
            digest.as_mut_slice().zeroize();
            Ok(out)
        }
        (None, None) => Err(KdbError::AuthenticationFailed),
    }
}

fn derive_keyfile_hash(raw: &[u8]) -> Zeroizing<[u8; 32]> {
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(raw);
        return out;
    }
    if raw.len() == 64 && raw.iter().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(raw) {
            if decoded.len() == 32 {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&decoded);
                return out;
            }
        }
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        if let (Some(start), Some(end)) = (text.find("<Data>"), text.find("</Data>")) {
            let b64 = text[start + 6..end].trim();
            if let Ok(mut decoded) = BASE64.decode(b64) {
                if decoded.len() == 32 {
                    let mut out = Zeroizing::new([0u8; 32]);
                    out.copy_from_slice(&decoded);
                    decoded.zeroize();
                    return out;
                }
                decoded.zeroize();
            }
        }
    }
    sha256_zeroizing(raw)
}

fn sha256_zeroizing(input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    let mut digest = Sha256::digest(input);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}

fn decrypt_aes256_cbc(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, KdbError> {
    let cipher = Aes256::new_from_slice(key).map_err(|_| KdbError::Malformed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = Zeroizing::new(*iv);
    let mut block_buf = Zeroizing::new([0u8; 16]);

    for (idx, chunk) in ciphertext.chunks_exact(16).enumerate() {
        if idx.is_multiple_of(CANCEL_CHECK_INTERVAL_BLOCKS) {
            check_cancelled(cancelled)?;
        }
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);

        let mut block = aes::Block::from(ct);
        cipher.decrypt_block(&mut block);
        block_buf.copy_from_slice(block.as_slice());
        block.as_mut_slice().zeroize();

        for i in 0..16 {
            block_buf[i] ^= prev[i];
        }
        plaintext.extend_from_slice(&*block_buf);
        prev.copy_from_slice(&ct);
    }

    Ok(plaintext)
}

fn decrypt_twofish256_cbc(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, KdbError> {
    let cipher = Twofish::new_from_slice(key).map_err(|_| KdbError::Malformed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = Zeroizing::new(*iv);
    let mut block_buf = Zeroizing::new([0u8; 16]);

    for (idx, chunk) in ciphertext.chunks_exact(16).enumerate() {
        if idx.is_multiple_of(CANCEL_CHECK_INTERVAL_BLOCKS) {
            check_cancelled(cancelled)?;
        }
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);

        let mut block = TwofishBlock::<Twofish>::from(ct);
        cipher.decrypt_block(&mut block);
        block_buf.copy_from_slice(block.as_slice());
        block.as_mut_slice().zeroize();

        for i in 0..16 {
            block_buf[i] ^= prev[i];
        }
        plaintext.extend_from_slice(&*block_buf);
        prev.copy_from_slice(&ct);
    }

    Ok(plaintext)
}

fn unpad_pkcs7_zeroizing(mut data: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, KdbError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(KdbError::AuthenticationFailed);
    }
    let pad = *data.last().ok_or(KdbError::AuthenticationFailed)? as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err(KdbError::AuthenticationFailed);
    }
    let start = data.len() - pad;
    let mut ok = subtle::Choice::from(1u8);
    for &b in &data[start..] {
        ok &= b.ct_eq(&(pad as u8));
    }
    if !bool::from(ok) {
        return Err(KdbError::AuthenticationFailed);
    }
    data[start..].zeroize();
    data.truncate(start);
    Ok(data)
}

fn parse_tlv_payload(
    payload: &[u8],
    num_groups: u32,
    num_entries: u32,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<KdbEntry>, KdbError> {
    let mut pos = 0usize;
    let mut groups: HashMap<u32, String> = HashMap::new();
    let mut level_stack: Vec<String> = Vec::new();

    for g_idx in 0..num_groups {
        if g_idx.is_multiple_of(256) {
            check_cancelled(cancelled)?;
        }
        let mut group_id: Option<u32> = None;
        let mut group_name: Option<String> = None;
        let mut group_level: usize = 0;
        let mut terminated = false;

        while pos < payload.len() {
            let (field_type, field_data) = read_tlv_field(payload, &mut pos)?;
            match field_type {
                0x0001 => {
                    if field_data.len() == 4 {
                        group_id = Some(u32::from_le_bytes([
                            field_data[0],
                            field_data[1],
                            field_data[2],
                            field_data[3],
                        ]));
                    }
                }
                0x0002 => {
                    group_name = decode_cstr(field_data);
                }
                0x0008 => {
                    if field_data.len() == 2 {
                        group_level = u16::from_le_bytes([field_data[0], field_data[1]]) as usize;
                    }
                }
                0xFFFF => {
                    terminated = true;
                    break;
                }
                _ => {}
            }
        }
        if !terminated {
            return Err(KdbError::Malformed);
        }
        if let (Some(gid), Some(name)) = (group_id, group_name) {
            let bounded_level = group_level.min(level_stack.len());
            level_stack.truncate(bounded_level);
            level_stack.push(name);
            groups.insert(gid, level_stack.join("/"));
        }
    }

    let mut entries = Vec::new();
    for e_idx in 0..num_entries {
        if e_idx.is_multiple_of(256) {
            check_cancelled(cancelled)?;
        }
        let mut group_id: Option<u32> = None;
        let mut title: Option<String> = None;
        let mut url: Option<String> = None;
        let mut username: Option<String> = None;
        let mut password: Option<Zeroizing<String>> = None;
        let mut notes: Option<Zeroizing<String>> = None;
        let mut created_at: Option<String> = None;
        let mut modified_at: Option<String> = None;
        let mut expires_at: Option<String> = None;
        let mut terminated = false;

        while pos < payload.len() {
            let (field_type, field_data) = read_tlv_field(payload, &mut pos)?;
            match field_type {
                0x0002 => {
                    if field_data.len() == 4 {
                        group_id = Some(u32::from_le_bytes([
                            field_data[0],
                            field_data[1],
                            field_data[2],
                            field_data[3],
                        ]));
                    }
                }
                0x0004 => title = decode_cstr(field_data),
                0x0005 => url = decode_cstr(field_data),
                0x0006 => username = decode_cstr(field_data),
                0x0007 => password = decode_secret_cstr(field_data),
                0x0008 => notes = decode_secret_cstr(field_data),
                0x0009 => created_at = decode_kdb_date(field_data),
                0x000A => modified_at = decode_kdb_date(field_data),
                0x000C => expires_at = decode_kdb_date(field_data),
                0xFFFF => {
                    terminated = true;
                    break;
                }
                _ => {}
            }
        }
        if !terminated {
            return Err(KdbError::Malformed);
        }

        let is_meta_info = title.as_deref() == Some("Meta-Info")
            && username.as_deref() == Some("SYSTEM")
            && url.as_deref() == Some("$");
        if is_meta_info {
            continue;
        }

        if entries.len() >= max_records {
            break;
        }

        let group_or_folder = group_id.and_then(|gid| groups.get(&gid).cloned());
        entries.push(KdbEntry {
            title,
            url,
            username,
            group_or_folder,
            password,
            notes,
            created_at,
            modified_at,
            expires_at,
        });
    }

    Ok(entries)
}

fn read_tlv_field<'a>(payload: &'a [u8], pos: &mut usize) -> Result<(u16, &'a [u8]), KdbError> {
    if payload.len().saturating_sub(*pos) < 6 {
        return Err(KdbError::Malformed);
    }
    let field_type = u16::from_le_bytes([payload[*pos], payload[*pos + 1]]);
    let field_size = u32::from_le_bytes([
        payload[*pos + 2],
        payload[*pos + 3],
        payload[*pos + 4],
        payload[*pos + 5],
    ]) as usize;
    *pos += 6;
    let end = pos.checked_add(field_size).ok_or(KdbError::Malformed)?;
    if end > payload.len() {
        return Err(KdbError::Malformed);
    }
    let slice = &payload[*pos..end];
    *pos = end;
    Ok((field_type, slice))
}

fn decode_cstr(raw: &[u8]) -> Option<String> {
    let trimmed = strip_trailing_nuls(raw);
    if trimmed.is_empty() {
        return None;
    }
    let s = String::from_utf8_lossy(trimmed).into_owned();
    if s.is_empty() { None } else { Some(s) }
}

fn decode_secret_cstr(raw: &[u8]) -> Option<Zeroizing<String>> {
    let trimmed = strip_trailing_nuls(raw);
    if trimmed.is_empty() {
        return None;
    }
    let s = Zeroizing::new(String::from_utf8_lossy(trimmed).into_owned());
    if s.is_empty() { None } else { Some(s) }
}

fn strip_trailing_nuls(mut raw: &[u8]) -> &[u8] {
    while let Some(&0) = raw.last() {
        raw = &raw[..raw.len() - 1];
    }
    raw
}

pub fn decode_kdb_date(raw: &[u8]) -> Option<String> {
    if raw.len() != 5 {
        return None;
    }
    let dw1 = raw[0] as u32;
    let dw2 = raw[1] as u32;
    let dw3 = raw[2] as u32;
    let dw4 = raw[3] as u32;
    let dw5 = raw[4] as u32;

    let year = (dw1 << 6) | (dw2 >> 2);
    let month = ((dw2 & 0x03) << 2) | (dw3 >> 6);
    let day = (dw3 >> 1) & 0x1F;
    let hour = ((dw3 & 0x01) << 4) | (dw4 >> 4);
    let minute = ((dw4 & 0x0F) << 2) | (dw5 >> 6);
    let second = dw5 & 0x3F;

    if year == 0
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, KdbError> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(KdbError::Malformed)?
        .try_into()
        .map_err(|_| KdbError::Malformed)?;
    Ok(u32::from_le_bytes(bytes))
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), KdbError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(KdbError::Cancelled)
    } else {
        Ok(())
    }
}
