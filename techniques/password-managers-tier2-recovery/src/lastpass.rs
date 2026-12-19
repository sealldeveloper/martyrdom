//! Pure-Rust LastPass local vault (`LPAV`) parser and authenticated-validation decryptor.
//!
//! Supports raw binary `LPAV` chunk streams, base64-encoded `LPAV` blobs, and JSON
//! session wrappers (`lpsession*`) containing a base64 `LPAV` blob.
//! Parses `LPAV`, `ITER`, `SHAR`, and `ACCT` chunks and decrypts AES-256-CBC (`!IV|CT`,
//! `!b64(IV)|b64(CT)`, `!IV||CT`) and legacy AES-256-ECB fields with strict PKCS#7 and
//! UTF-8 fail-closed validation.

use aes::{
    Aes256,
    cipher::{BlockDecrypt, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pbkdf2::pbkdf2_hmac;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_LASTPASS_ITERATIONS: u32 = 100_100;
pub const MAX_LASTPASS_ITERATIONS: u32 = 2_000_000;
const MAX_CHUNKS: usize = 500_000;
const MAX_SUBITEMS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastPassError {
    Malformed,
    WorkFactorLimit,
    AuthenticationFailed,
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct LastPassVault {
    pub version: Option<String>,
    pub stored_iterations: Option<u32>,
    pub stored_email: Option<String>,
    pub accounts: Vec<RawAccount>,
    pub shared_folders: Vec<RawSharedFolder>,
}

impl LastPassVault {
    pub fn effective_iterations(&self, configured: Option<u32>) -> Result<u32, LastPassError> {
        let iters = configured
            .or(self.stored_iterations)
            .unwrap_or(DEFAULT_LASTPASS_ITERATIONS);
        if iters == 0 || iters > MAX_LASTPASS_ITERATIONS {
            return Err(LastPassError::WorkFactorLimit);
        }
        Ok(iters)
    }

    pub fn kdf_summary(&self, iterations: u32) -> String {
        let ver = self.version.as_deref().unwrap_or("unknown");
        format!(
            "lastpass_pbkdf2_hmac_sha256(iterations={iterations}, lpav={ver}, accounts={}, shared_folders={})",
            self.accounts.len(),
            self.shared_folders.len()
        )
    }
}

#[derive(Debug, Clone)]
pub struct RawSharedFolder {
    pub id: Option<String>,
    pub has_encrypted_name: bool,
}

#[derive(Debug, Clone)]
pub struct RawAccount {
    pub id: Option<String>,
    pub name_enc: Vec<u8>,
    pub group_enc: Vec<u8>,
    pub url_raw: Vec<u8>,
    pub notes_enc: Vec<u8>,
    pub username_enc: Vec<u8>,
    pub password_enc: Vec<u8>,
    pub totp_enc: Option<Vec<u8>>,
    pub created_gmt: Option<String>,
    pub modified_gmt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecryptedLastPassEntry {
    pub title: Option<String>,
    pub group_or_folder: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    pub totp_secret: Option<Zeroizing<String>>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
}

pub fn has_lpav_magic(data: &[u8]) -> bool {
    data.len() >= 8 && &data[0..4] == b"LPAV"
}

pub fn parse_vault(raw: &[u8]) -> Result<LastPassVault, LastPassError> {
    let (blob, stored_iterations, stored_email) = extract_lpav_bytes(raw)?;
    parse_lpav_chunks(&blob, stored_iterations, stored_email)
}

fn extract_lpav_bytes(
    raw: &[u8],
) -> Result<(Vec<u8>, Option<u32>, Option<String>), LastPassError> {
    if has_lpav_magic(raw) {
        return Ok((raw.to_vec(), None, None));
    }

    // Check JSON session wrapper (e.g. lpsession*).
    let trimmed = trim_ascii(raw);
    if trimmed.first() == Some(&b'{') {
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) {
            let blob_str = obj
                .get("blob")
                .or_else(|| obj.get("vault_blob"))
                .or_else(|| obj.get("vault"))
                .and_then(Value::as_str);
            if let Some(b64) = blob_str {
                let decoded = decode_base64_ignoring_ws(b64.as_bytes())?;
                if has_lpav_magic(&decoded) {
                    let stored_iterations = obj
                        .get("iterations")
                        .or_else(|| obj.get("key_iteration_count"))
                        .or_else(|| obj.get("keyIterations"))
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok());
                    let stored_email = obj
                        .get("email")
                        .or_else(|| obj.get("username"))
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty() && s.len() <= 512);
                    return Ok((decoded, stored_iterations, stored_email));
                }
            }
        }
    }

    // Check raw base64-encoded LPAV blob.
    if !trimmed.is_empty()
        && trimmed
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n' | b' ' | b'\t'))
    {
        if let Ok(decoded) = decode_base64_ignoring_ws(trimmed) {
            if has_lpav_magic(&decoded) {
                return Ok((decoded, None, None));
            }
        }
    }

    Err(LastPassError::Malformed)
}

fn parse_lpav_chunks(
    blob: &[u8],
    mut stored_iterations: Option<u32>,
    stored_email: Option<String>,
) -> Result<LastPassVault, LastPassError> {
    let mut pos = 0usize;
    let mut version: Option<String> = None;
    let mut accounts = Vec::new();
    let mut shared_folders = Vec::new();
    let mut chunk_count = 0usize;

    while pos < blob.len() {
        chunk_count += 1;
        if chunk_count > MAX_CHUNKS {
            return Err(LastPassError::Malformed);
        }
        if blob.len() - pos < 8 {
            return Err(LastPassError::Malformed);
        }
        let tag = &blob[pos..pos + 4];
        if !tag.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_') {
            return Err(LastPassError::Malformed);
        }
        let size = u32::from_be_bytes([
            blob[pos + 4],
            blob[pos + 5],
            blob[pos + 6],
            blob[pos + 7],
        ]) as usize;
        pos += 8;
        let end = pos.checked_add(size).ok_or(LastPassError::Malformed)?;
        if end > blob.len() {
            return Err(LastPassError::Malformed);
        }
        let payload = &blob[pos..end];
        pos = end;

        match tag {
            b"LPAV" => {
                if let Ok(v) = std::str::from_utf8(payload) {
                    let clean = v.trim();
                    if !clean.is_empty() && clean.len() <= 64 {
                        version = Some(clean.to_owned());
                    }
                }
            }
            b"ITER" => {
                if payload.len() == 4 {
                    stored_iterations = Some(u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]));
                } else if let Ok(s) = std::str::from_utf8(payload) {
                    if let Ok(n) = s.trim().parse::<u32>() {
                        stored_iterations = Some(n);
                    }
                }
            }
            b"SHAR" => {
                let items = parse_chunk_items(payload)?;
                let id = items
                    .first()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| s.to_owned())
                    .filter(|s| !s.is_empty());
                let has_encrypted_name = items.get(2).is_some_and(|b| !b.is_empty());
                shared_folders.push(RawSharedFolder {
                    id,
                    has_encrypted_name,
                });
            }
            b"ACCT" => {
                let items = parse_chunk_items(payload)?;
                if items.len() < 9 {
                    return Err(LastPassError::Malformed);
                }
                let id = std::str::from_utf8(items[0])
                    .ok()
                    .map(|s| s.to_owned())
                    .filter(|s| !s.is_empty());
                let totp_enc = if let Some(t) = items.get(37) {
                    if t.is_empty() { None } else { Some(t.to_vec()) }
                } else if items.len() == 10 && items[9].starts_with(b"!") {
                    Some(items[9].to_vec())
                } else {
                    None
                };
                let modified_gmt = items
                    .get(31)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .and_then(crate::format_unix_timestamp);
                let created_gmt = items
                    .get(34)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .and_then(crate::format_unix_timestamp);

                accounts.push(RawAccount {
                    id,
                    name_enc: items[1].to_vec(),
                    group_enc: items[2].to_vec(),
                    url_raw: items[3].to_vec(),
                    notes_enc: items[4].to_vec(),
                    username_enc: items[7].to_vec(),
                    password_enc: items[8].to_vec(),
                    totp_enc,
                    created_gmt,
                    modified_gmt,
                });
            }
            _ => {}
        }
    }

    if version.is_none() {
        return Err(LastPassError::Malformed);
    }

    Ok(LastPassVault {
        version,
        stored_iterations,
        stored_email,
        accounts,
        shared_folders,
    })
}

fn parse_chunk_items(payload: &[u8]) -> Result<Vec<&[u8]>, LastPassError> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        if items.len() >= MAX_SUBITEMS {
            return Err(LastPassError::Malformed);
        }
        if payload.len() - pos < 4 {
            return Err(LastPassError::Malformed);
        }
        let len = u32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]) as usize;
        pos += 4;
        let end = pos.checked_add(len).ok_or(LastPassError::Malformed)?;
        if end > payload.len() {
            return Err(LastPassError::Malformed);
        }
        items.push(&payload[pos..end]);
        pos = end;
    }
    Ok(items)
}

pub fn derive_key(
    password: &str,
    email: &str,
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, LastPassError> {
    if iterations == 0 || iterations > MAX_LASTPASS_ITERATIONS {
        return Err(LastPassError::WorkFactorLimit);
    }
    let email_lower = Zeroizing::new(email.trim().to_ascii_lowercase());
    let mut key = Zeroizing::new([0u8; 32]);
    if iterations == 1 {
        let mut hasher = Sha256::new();
        hasher.update(email_lower.as_bytes());
        hasher.update(password.as_bytes());
        let mut digest = hasher.finalize();
        key.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    } else {
        pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            email_lower.as_bytes(),
            iterations,
            &mut *key,
        );
    }
    Ok(key)
}

pub fn decrypt_accounts(
    vault: &LastPassVault,
    password: &str,
    email: &str,
    iterations: u32,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<DecryptedLastPassEntry>, LastPassError> {
    check_cancelled(cancelled)?;
    let key = derive_key(password, email, iterations)?;
    check_cancelled(cancelled)?;

    // Buffer all decrypted accounts before returning so any failed account fails closed cleanly.
    let mut entries = Vec::with_capacity(vault.accounts.len().min(max_records));
    let mut decrypted_any_encrypted_field = false;

    for acct in &vault.accounts {
        check_cancelled(cancelled)?;
        if entries.len() >= max_records {
            break;
        }

        let name = decrypt_text_field(&key, &acct.name_enc, &mut decrypted_any_encrypted_field)?;
        let group = decrypt_text_field(&key, &acct.group_enc, &mut decrypted_any_encrypted_field)?;
        let url = decode_or_decrypt_url(&key, &acct.url_raw, &mut decrypted_any_encrypted_field)?;
        let notes = decrypt_secret_field(&key, &acct.notes_enc, &mut decrypted_any_encrypted_field)?;
        let username =
            decrypt_text_field(&key, &acct.username_enc, &mut decrypted_any_encrypted_field)?;
        let password_val =
            decrypt_secret_field(&key, &acct.password_enc, &mut decrypted_any_encrypted_field)?;
        let totp_secret = match acct.totp_enc.as_deref() {
            Some(raw_totp) => {
                decrypt_secret_field(&key, raw_totp, &mut decrypted_any_encrypted_field)?
            }
            None => None,
        };

        entries.push(DecryptedLastPassEntry {
            title: name,
            group_or_folder: group,
            url,
            username,
            password: password_val,
            notes,
            totp_secret,
            created_at: acct.created_gmt.clone(),
            modified_at: acct.modified_gmt.clone(),
        });
    }

    drop(key);

    if !vault.accounts.is_empty() && !decrypted_any_encrypted_field {
        // Nothing was encrypted in any account; still valid empty-field accounts.
    }

    Ok(entries)
}

fn decode_or_decrypt_url(
    key: &[u8; 32],
    raw: &[u8],
    decrypted_any: &mut bool,
) -> Result<Option<String>, LastPassError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw[0] == b'!' {
        return decrypt_text_field(key, raw, decrypted_any);
    }
    if raw.len().is_multiple_of(2) && raw.iter().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(raw) {
            if let Ok(s) = String::from_utf8(decoded) {
                if !s.is_empty() && is_valid_text(&s) {
                    return Ok(Some(s));
                }
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        if is_valid_text(s) {
            return Ok(Some(s.to_owned()));
        }
    }
    Err(LastPassError::AuthenticationFailed)
}

fn decrypt_text_field(
    key: &[u8; 32],
    raw: &[u8],
    decrypted_any: &mut bool,
) -> Result<Option<String>, LastPassError> {
    let Some(secret) = decrypt_secret_field(key, raw, decrypted_any)? else {
        return Ok(None);
    };
    Ok(Some(secret.as_str().to_owned()))
}

fn decrypt_secret_field(
    key: &[u8; 32],
    raw: &[u8],
    decrypted_any: &mut bool,
) -> Result<Option<Zeroizing<String>>, LastPassError> {
    if raw.is_empty() {
        return Ok(None);
    }
    *decrypted_any = true;
    let plaintext = decrypt_lp_field_bytes(key, raw)?;
    let s = std::str::from_utf8(&plaintext).map_err(|_| LastPassError::AuthenticationFailed)?;
    if !is_valid_text(s) {
        return Err(LastPassError::AuthenticationFailed);
    }
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Zeroizing::new(s.to_owned())))
    }
}

fn is_valid_text(s: &str) -> bool {
    !s.chars()
        .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{FFFD}')
}

fn decrypt_lp_field_bytes(
    key: &[u8; 32],
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LastPassError> {
    if raw[0] == b'!' {
        // Variant 1: '!' + <16B raw IV> + '|' + <raw ciphertext>
        if raw.len() >= 18 + 16
            && raw[17] == b'|'
            && (raw.len() - 18).is_multiple_of(16)
        {
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&raw[1..17]);
            return decrypt_aes256_cbc_pkcs7(key, &iv, &raw[18..]);
        }

        // Variant 2: '!' + base64(16B IV) + '|' + base64(ciphertext)
        if let Some(pipe_idx) = raw[1..].iter().position(|&b| b == b'|') {
            let iv_b64 = &raw[1..1 + pipe_idx];
            let ct_b64 = &raw[1 + pipe_idx + 1..];
            if let (Ok(iv_vec), Ok(ct_vec)) = (BASE64.decode(iv_b64), BASE64.decode(ct_b64)) {
                if iv_vec.len() == 16 && !ct_vec.is_empty() && ct_vec.len().is_multiple_of(16) {
                    let mut iv = [0u8; 16];
                    iv.copy_from_slice(&iv_vec);
                    return decrypt_aes256_cbc_pkcs7(key, &iv, &ct_vec);
                }
            }
        }

        // Variant 3: '!' + <16B raw IV> + <raw ciphertext> (standard lpass binary format)
        if raw.len() >= 33 && (raw.len() - 17).is_multiple_of(16) {
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&raw[1..17]);
            return decrypt_aes256_cbc_pkcs7(key, &iv, &raw[17..]);
        }

        return Err(LastPassError::AuthenticationFailed);
    }

    // Legacy AES-256-ECB (raw multiple of 16 bytes)
    if raw.len() >= 16 && raw.len().is_multiple_of(16) {
        return decrypt_aes256_ecb_pkcs7(key, raw);
    }

    Err(LastPassError::AuthenticationFailed)
}

fn decrypt_aes256_cbc_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LastPassError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(LastPassError::AuthenticationFailed);
    }
    let cipher = Aes256::new_from_slice(key).map_err(|_| LastPassError::Malformed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = Zeroizing::new(*iv);
    let mut block_buf = Zeroizing::new([0u8; 16]);

    for chunk in ciphertext.chunks_exact(16) {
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

    unpad_pkcs7_zeroizing(plaintext)
}

fn decrypt_aes256_ecb_pkcs7(
    key: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LastPassError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(LastPassError::AuthenticationFailed);
    }
    let cipher = Aes256::new_from_slice(key).map_err(|_| LastPassError::Malformed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));

    for chunk in ciphertext.chunks_exact(16) {
        let mut block = aes::Block::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        plaintext.extend_from_slice(block.as_slice());
        block.as_mut_slice().zeroize();
    }

    unpad_pkcs7_zeroizing(plaintext)
}

fn unpad_pkcs7_zeroizing(
    mut data: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, LastPassError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(LastPassError::AuthenticationFailed);
    }
    let pad = *data.last().ok_or(LastPassError::AuthenticationFailed)? as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err(LastPassError::AuthenticationFailed);
    }
    let start = data.len() - pad;
    let mut ok = subtle::Choice::from(1u8);
    for &b in &data[start..] {
        ok &= b.ct_eq(&(pad as u8));
    }
    if !bool::from(ok) {
        return Err(LastPassError::AuthenticationFailed);
    }
    data[start..].zeroize();
    data.truncate(start);
    Ok(data)
}

fn decode_base64_ignoring_ws(raw: &[u8]) -> Result<Vec<u8>, LastPassError> {
    let cleaned: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    BASE64
        .decode(&cleaned)
        .map_err(|_| LastPassError::Malformed)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), LastPassError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(LastPassError::Cancelled)
    } else {
        Ok(())
    }
}
